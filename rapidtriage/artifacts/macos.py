from __future__ import annotations

import datetime as dt
import plistlib
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from xml.parsers.expat import ExpatError

from ..core.collector_errors import classify_collector_error
from ..core.evidence_volumes import unix_volume_roots
from ..core.files.recorded_times import file_modified, folder_modified
from ..core.models import ArtifactRecord
from ..core.sqlite_snapshot import DatabaseCopy, SqliteSourceChangedError
from ._coverage import (
    collect_homes,
    failed_source_record,
    isolated_rows,
    without_repeated_refusals,
)
from ._shared import (
    changed_source_record,
    file_hashes,
    hashed_source_or_refusal,
    plist_text,
    read_numbers,
    regex_candidates,
)
from ._walk import iter_evidence_paths, sorted_evidence_files
from .fsevents import decode_fsevents
from .linux import SHELL_HISTORY_NAMES
from .macos_history import (
    collect_crontabs,
    collect_install_history,
    collect_shell_histories,
    root_home,
)
from .macos_login_items import (
    USER_AGENT_STORE,
    USER_LOGIN_ITEMS,
    collect_background_items,
    collect_user_login_items,
)
from .windows.browser import (
    build_browser_artifacts,
    build_browser_storage_only_artifacts,
    collect_ai_service_export_artifacts,
    extract_chromium_history_and_downloads,
    extract_firefox_history_and_downloads,
    sqlite_table_exists,
)
from .windows.browser.row_records import (
    BrowserRowContext,
    browser_parse_error_record,
    sqlite_failure_reason,
)
from .windows.common import open_sqlite_snapshot

PARSER_VERSION = "macos-system-v7"
NATIVE_SCAN_LIMIT = 8 * 1024 * 1024
MACOS_EPOCH = dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc)
# WHY: evidence completeness: only the Shared folder is no home; a kept Guest home shows what the guest account did.
SKIP_USERS = {"shared"}
CHROMIUM_BROWSER_ROOTS = (
    ("chrome", ("Library", "Application Support", "Google", "Chrome")),
    ("edge", ("Library", "Application Support", "Microsoft Edge")),
    ("brave", ("Library", "Application Support", "BraveSoftware", "Brave-Browser")),
)
FIREFOX_PROFILE_ROOT = ("Library", "Application Support", "Firefox", "Profiles")
SAFARI_HISTORY = ("Library", "Safari", "History.db")
QUARANTINE_DB = ("Library", "Preferences", "com.apple.LaunchServices.QuarantineEventsV2")
LAUNCH_AGENT_DIRS = (
    ("Library", "LaunchAgents"),
    ("Library", "LaunchDaemons"),
)
# WHY: evidence identity: these places exist only on a system volume, and the ones below only in the home of a user.
SYSTEM_FOLDERS = (
    ("System", "Library"),
    ("private", "etc"),
    ("private", "var"),
    ("Library", "LaunchDaemons"),
    ("Library", "Receipts", "InstallHistory.plist"),
    ("Library", "Extensions"),
    ("Library", "Preferences", "SystemConfiguration"),
)
LOGIN_STORES = (USER_AGENT_STORE, USER_LOGIN_ITEMS)
HOME_FILES = (
    SAFARI_HISTORY,
    QUARANTINE_DB,
    FIREFOX_PROFILE_ROOT,
    *(parts for _browser, parts in CHROMIUM_BROWSER_ROOTS),
    *((name,) for name in (*SHELL_HISTORY_NAMES, ".bash_sessions", ".zsh_sessions")),
)
LAUNCH_START_KEYS = (
    "RunAtLoad",
    "KeepAlive",
    "StartInterval",
    "StartCalendarInterval",
    "WatchPaths",
    "QueueDirectories",
    "StartOnMount",
    "Sockets",
    "MachServices",
    "LaunchEvents",
)
USER_TCC_DB = ("Library", "Application Support", "com.apple.TCC", "TCC.db")
TCC_AUTH_VALUES = {0: False, 1: "unknown", 2: True, 3: "limited"}
SYSTEM_TCC_DB = ("Library", "Application Support", "com.apple.TCC", "TCC.db")
MACOS_NATIVE_TARGETS = (
    ("macos-unified-log-file", "macos-unified-log-native-inventory", ("private", "var", "db", "diagnostics"), {".tracev3", ".uuidtext", ".timesync"}),
    ("macos-spotlight-store", "macos-spotlight-native-inventory", (".Spotlight-V100",), {".db", ".store", ""}),
    ("macos-fsevents-file", "macos-fsevents-native-inventory", (".fseventsd",), {".fseventsd", ""}),
)
MACOS_SUSPICIOUS_TERMS = (
    "osascript",
    "launchagent",
    "tcc",
    "chmod +x",
    "curl ",
    "python ",
    "zsh ",
    "bash ",
    "ssh ",
)
MACOS_PATH_RE = re.compile(r"(?i)(?:/Users/|/Applications/|/Library/|/System/|/private/)[^\x00\r\n\t\"'<>]{4,260}")
URL_RE = re.compile(r"(?i)\bhttps?://[^\s\x00\"'<>]{4,240}")
HIGH_VALUE_TCC_SERVICES = {
    "kTCCServiceAccessibility",
    "kTCCServiceAddressBook",
    "kTCCServiceAppleEvents",
    "kTCCServiceCamera",
    "kTCCServiceListenEvent",
    "kTCCServiceMicrophone",
    "kTCCServicePhotos",
    "kTCCServicePostEvent",
    "kTCCServiceScreenCapture",
    "kTCCServiceSystemPolicyAllFiles",
    "kTCCServiceSystemPolicyDesktopFolder",
    "kTCCServiceSystemPolicyDocumentsFolder",
    "kTCCServiceSystemPolicyDownloadsFolder",
    "kTCCServiceSystemPolicyNetworkVolumes",
    "kTCCServiceSystemPolicyRemovableVolumes",
}


class MacOsSystemArtifactsProvider:
    name = "macos-system-artifacts"
    collector_kind = "macos-system"
    collection_version = "macos-system-v8"
    description = "macOS user, browser, quarantine, TCC privacy permission, and LaunchAgent triage artifacts"
    target_platform = "macos"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        return without_repeated_refusals(self.collect_records(root))

    def collect_records(self, root: Path) -> Iterable[ArtifactRecord]:
        roots = unix_volume_roots(root)
        volumes = [volume for volume in roots if looks_like_macos_evidence(volume)]
        for volume in volumes:
            # WHY: only the evidence root can be an extracted home; the folder name of a collection is no user.
            alone = volume == root and not (volume / "Users").is_dir()
            system = not alone or has_any(volume, SYSTEM_FOLDERS)
            yield from self.collect_volume(volume, extracted_home=alone and (not system or has_any(volume, (*HOME_FILES, *LOGIN_STORES))), system=system)
        if volumes or any(has_any(volume, ((".fseventsd",), (".Spotlight-V100",))) for volume in roots):
            yield from isolated_system_rows(root, "native-inventory", lambda: collect_macos_native_inventory(root))
        if volumes:
            yield from isolated_system_rows(
                root, "ai-service-exports",
                lambda: collect_ai_service_export_artifacts(root, provider=self.name, parser_version=PARSER_VERSION),
            )

    def collect_volume(self, volume: Path, *, extracted_home: bool, system: bool) -> Iterable[ArtifactRecord]:
        shared = extracted_home and system
        yield from collect_homes(
            self.name,
            volume / "Users",
            lambda: macos_home_candidates(volume, extracted_home=extracted_home),
            lambda home: collect_macos_home(home, shared_library=shared),
        )
        if system:
            system_tcc = volume.joinpath(*SYSTEM_TCC_DB)
            yield from isolated_system_rows(volume, "tcc", lambda: collect_tcc_permissions(system_tcc, owner="system", scope="system"))
            yield from isolated_system_rows(volume, "launch-agents", lambda: collect_system_launch_agents(volume))
        for collector, collect in (
            ("shell-history", lambda: (row for home in root_home(volume) for row in collect_shell_histories(home, self.name))),
            ("install-history", lambda: collect_install_history(volume, self.name)),
            ("cron", lambda: collect_crontabs(volume, self.name, system=owns_system_cron(volume))),
            ("login-items", lambda: collect_background_items(volume, self.name)),
        ):
            yield from isolated_system_rows(volume, collector, collect)


def isolated_system_rows(
    root: Path, collector: str, collect: Callable[[], Iterable[ArtifactRecord]]
) -> Iterable[ArtifactRecord]:
    return isolated_rows(
        MacOsSystemArtifactsProvider.name,
        root,
        collect,
        subject_ko=f"macOS 시스템 항목({collector})을",
        collector=collector,
    )


def has_any(root: Path, places: Iterable[tuple[str, ...]]) -> bool:
    return any(root.joinpath(*parts).exists() for parts in places)


def macos_history_files(root: Path) -> set[Path]:
    """History sources shared with the Linux passwd walk, excluding macOS-only session files."""
    try:
        if not looks_like_macos_evidence(root):
            return set()
        homes = [*macos_home_candidates(root, extracted_home=False), *root_home(root)]
        return {path.resolve() for home in homes for name in SHELL_HISTORY_NAMES if (path := home / name).is_file()}
    except OSError:
        return set()


def owns_system_cron(root: Path) -> bool:
    return has_any(root, SYSTEM_FOLDERS) and looks_like_macos_evidence(root)


def looks_like_macos_evidence(root: Path) -> bool:
    if any(root.joinpath(*parts).is_dir() for parts in (("System", "Library"), ("private", "var", "db"), ("Library", "LaunchDaemons"))):
        return True
    return any(_has_library(candidate) for candidate in macos_home_candidates(root))


def _has_library(home: Path) -> bool:
    try:
        return (home / "Library").is_dir()
    except OSError:
        return False


def macos_home_candidates(root: Path, *, extracted_home: bool = True) -> list[Path]:
    """Entries of ``Users``, not checked to be folders; without one ``root`` itself when it can be an ``extracted_home``."""
    users_dir = root / "Users"
    if users_dir.is_dir():
        return sorted(
            (item for item in users_dir.iterdir() if item.name.lower() not in SKIP_USERS), key=lambda item: item.name.lower()
        )
    return [root] if extracted_home and (root / "Library").is_dir() else []


def collect_macos_home(user_root: Path, *, shared_library: bool = False) -> Iterable[ArtifactRecord]:
    """Rows of one home; ``shared_library`` when its ``Library`` is that of the system too, whose rows own TCC and launchd."""
    # WHY: evidence identity: login stores alone, beside files of the system, do not show that the folder is named after a user.
    user = user_root.name if not shared_library or has_any(user_root, HOME_FILES) else ""
    yield user_profile_record(user_root, user)
    user_tcc = user_root.joinpath(*USER_TCC_DB)
    for collector, collect in (
        ("browsers", lambda: collect_macos_browsers(user_root)),
        ("quarantine", lambda: collect_quarantine_events(user_root)),
        ("tcc", lambda: collect_tcc_permissions(user_tcc, owner=user_root.name, scope="user")),
        ("launch-agents", lambda: collect_launch_agents(user_root)),
        ("shell-history", lambda: collect_shell_histories(user_root, MacOsSystemArtifactsProvider.name)),
        ("login-items", lambda: collect_user_login_items(user_root, MacOsSystemArtifactsProvider.name, user=user)),
    ):
        if shared_library and collector in {"tcc", "launch-agents"}:
            continue
        yield from isolated_rows(
            MacOsSystemArtifactsProvider.name,
            user_root,
            collect,
            subject_ko=f"사용자 폴더의 macOS 항목({collector})을",
            collector=collector,
        )


def user_profile_record(user_root: Path, user: str) -> ArtifactRecord:
    details = {
        "parser": "macos-user-profile",
        "parser_version": PARSER_VERSION,
        "coverage_status": "inventory",
        "reportability": "triage",
        "user_name": user,
        "home_path": str(user_root.resolve()),
        "source_path": str(user_root.resolve()),
        **folder_modified(user_root).fields("modified_at"),
    }
    return ArtifactRecord(
        provider=MacOsSystemArtifactsProvider.name,
        artifact_type="macos-user-profile",
        path=str(user_root.resolve()),
        supported=True,
        details=details,
    )


def collect_macos_browsers(user_root: Path) -> Iterable[ArtifactRecord]:
    for browser_name, relative_parts in CHROMIUM_BROWSER_ROOTS:
        browser_root = user_root.joinpath(*relative_parts)
        if not browser_root.is_dir():
            continue
        for profile_dir in sorted(browser_root.iterdir(), key=lambda item: item.name.lower()):
            if not profile_dir.is_dir():
                continue
            history_path = profile_dir / "History"
            errors: list[Exception] = []
            database_copy = DatabaseCopy()
            history_rows, download_rows = (
                extract_chromium_history_and_downloads(history_path, errors=errors, database_copy=database_copy)
                if history_path.is_file()
                else ([], [])
            )
            if history_rows or download_rows:
                yield from browser_records(
                    user_root, browser_name, profile_dir.name, history_path, database_copy, history_rows, download_rows
                )
            else:
                yield from build_browser_storage_only_artifacts(
                    provider=MacOsSystemArtifactsProvider.name,
                    user=user_root.name,
                    browser=browser_name,
                    profile=profile_dir.name,
                    profile_dir=profile_dir,
                    parser_version=PARSER_VERSION,
                    ai_conversation_artifact_type="macos-browser-ai-conversation",
                    storage_inventory_artifact_type="macos-browser-storage-inventory",
                )
            yield from unreadable_history_records(user_root, browser_name, profile_dir.name, history_path, errors)

    firefox_root = user_root.joinpath(*FIREFOX_PROFILE_ROOT)
    if firefox_root.is_dir():
        for profile_dir in sorted(firefox_root.iterdir(), key=lambda item: item.name.lower()):
            places_path = profile_dir / "places.sqlite"
            if not places_path.is_file():
                continue
            errors = []
            database_copy = DatabaseCopy()
            history_rows, download_rows = extract_firefox_history_and_downloads(
                places_path, errors=errors, database_copy=database_copy
            )
            if history_rows or download_rows:
                yield from browser_records(
                    user_root, "firefox", profile_dir.name, places_path, database_copy, history_rows, download_rows
                )
            yield from unreadable_history_records(user_root, "firefox", profile_dir.name, places_path, errors)

    safari_path = user_root.joinpath(*SAFARI_HISTORY)
    quarantine = user_root.joinpath(*QUARANTINE_DB)
    errors = []
    history_copy = DatabaseCopy()
    history_rows = extract_safari_history(safari_path, errors=errors, database_copy=history_copy) if safari_path.is_file() else []
    download_copy = DatabaseCopy()
    download_rows = extract_safari_download_rows_from_quarantine(quarantine, database_copy=download_copy)
    if history_rows or download_rows:
        path, snapshot = (safari_path, history_copy) if history_rows else (quarantine, download_copy)
        yield from browser_records(user_root, "safari", "Default", path, snapshot, history_rows, download_rows)
    yield from unreadable_history_records(user_root, "safari", "Default", safari_path, errors)


def unreadable_history_records(
    user_root: Path, browser: str, profile: str, path: Path, errors: Iterable[Exception]
) -> Iterable[ArtifactRecord]:
    """One ``browser-parse-error`` row per history database that could not be read."""
    context = BrowserRowContext(provider=MacOsSystemArtifactsProvider.name, user=user_root.name, browser=browser, profile=profile)
    for error in errors:
        yield browser_parse_error_record(context, path.resolve(), reason=sqlite_failure_reason(error), error=error)


def unreadable_database_records(path: Path, errors: Iterable[Exception]) -> Iterable[ArtifactRecord]:
    """One ``collection-error`` row per system database that could not be read."""
    for error in errors:
        if isinstance(error, SqliteSourceChangedError):
            yield changed_source_record(MacOsSystemArtifactsProvider.name, path.resolve())
            continue
        yield failed_source_record(
            MacOsSystemArtifactsProvider.name,
            path.resolve(),
            f"{path.name} 데이터베이스를 읽지 못했습니다({type(error).__name__}: {error}). "
            "원본 파일의 상태와 권한을 확인한 뒤 다시 수집하세요.",
            reason=sqlite_failure_reason(error),
            reason_code=classify_collector_error(error),
            error_type=type(error).__name__,
            error_message=str(error),
        )


def browser_records(
    user_root: Path,
    browser: str,
    profile: str,
    path: Path,
    database_copy: DatabaseCopy,
    history_rows: list[dict[str, object]],
    download_rows: list[dict[str, object]],
) -> list[ArtifactRecord]:
    return build_browser_artifacts(
        provider=MacOsSystemArtifactsProvider.name,
        artifact_type="macos-browser-history-downloads",
        user=user_root.name,
        browser=browser,
        profile=profile,
        source_path=path,
        database_copy=database_copy,
        history_rows=history_rows,
        download_rows=download_rows,
        parser="macos-browser-history",
        parser_version=PARSER_VERSION,
        ai_artifact_type="macos-browser-ai-usage",
        ai_conversation_artifact_type="macos-browser-ai-conversation",
        storage_inventory_artifact_type="macos-browser-storage-inventory",
    )


def extract_safari_history(
    history_db: Path, *, errors: list[Exception] | None = None, database_copy: DatabaseCopy | None = None
) -> list[dict[str, object]]:
    """Rows of one private copy, which ``database_copy`` then describes; a failed read is added to ``errors``."""
    try:
        with open_sqlite_snapshot(history_db, database_copy=database_copy) as connection:
            if not sqlite_table_exists(connection, "history_items") or not sqlite_table_exists(connection, "history_visits"):
                return []
            item_columns = table_columns(connection, "history_items")
            title = "NULL"
            if "title" in item_columns:
                title = "i.title"
            elif "title" in table_columns(connection, "history_visits"):
                title = "v.title"
            # WHY: format: Safari keeps the number of visits here and drops old rows of history_visits.
            visit_count = "COUNT(v.id) OVER (PARTITION BY i.id)"
            if "visit_count" in item_columns:
                visit_count = f"COALESCE(i.visit_count, {visit_count})"
            rows = []
            for row in connection.execute(
                f"""
                SELECT item_id, visit_id, url, title, visit_count, last_visit_time FROM (
                    SELECT i.id AS item_id, v.id AS visit_id, i.url, v.visit_time AS last_visit_time,
                           FIRST_VALUE({title}) OVER (
                               PARTITION BY i.id ORDER BY COALESCE({title}, '') = '', v.visit_time DESC, v.id DESC
                           ) AS title,
                           {visit_count} AS visit_count,
                           ROW_NUMBER() OVER (
                               PARTITION BY i.id ORDER BY v.visit_time DESC, v.id DESC
                           ) AS visit_rank
                    FROM history_items AS i
                    LEFT JOIN history_visits AS v ON v.history_item = i.id
                    WHERE i.url IS NOT NULL AND i.url != ''
                )
                WHERE visit_rank = 1
                ORDER BY last_visit_time DESC, url ASC
                """
            ):
                numbers, unread = read_numbers(visit_count=row["visit_count"])
                rows.append(
                    {
                        "source_table": "history_visits" if row["visit_id"] is not None else "history_items",
                        "source_row_id": row["visit_id"] if row["visit_id"] is not None else row["item_id"],
                        "url": row["url"],
                        "title": row["title"] or "",
                        **numbers,
                        "last_visited_at": isoformat_from_macos_absolute(row["last_visit_time"]),
                        **unread,
                    }
                )
            return rows
    except (sqlite3.DatabaseError, OSError) as exc:
        if errors is not None:
            errors.append(exc)
        return []


def extract_safari_download_rows_from_quarantine(path: Path, *, database_copy: DatabaseCopy | None = None) -> list[dict[str, object]]:
    if not path.is_file():
        return []
    database_copy = database_copy or DatabaseCopy()
    quarantine_rows = extract_quarantine_rows(path, database_copy=database_copy)
    source_hashes = copied_sha256(database_copy)
    rows: list[dict[str, object]] = []
    for index, row in enumerate(quarantine_rows):
        agent_name = str(row.get("agent_name") or "")
        data_url = str(row.get("data_url") or "")
        origin_url = str(row.get("origin_url") or "")
        if not is_safari_quarantine_download(agent_name=agent_name, data_url=data_url, origin_url=origin_url):
            continue
        rows.append(
            {
                "started_at": row.get("timestamp") or "",
                "ended_at": "",
                "source_url": data_url,
                "tab_url": origin_url,
                "target_path": "",
                "total_bytes": 0,
                "state": 0,
                "source_table": "LSQuarantineEvent",
                "source_index": index,
                "source_row_id": row.get("source_row_id"),
                "source_database": path.name,
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "download_evidence": "macos-quarantine",
                "download_source": "LaunchServices QuarantineEventsV2",
                "agent_name": agent_name,
                "sender_name": row.get("sender_name") or "",
                "validation_status": "macos-safari-quarantine-download-candidate",
                "reportability_warning": (
                    "QuarantineEventsV2 proves a downloaded item was registered by the agent; "
                    "correlate with filesystem hashes and browser history before reporting final download chronology."
                ),
            }
        )
    return rows


def is_safari_quarantine_download(*, agent_name: str, data_url: str, origin_url: str) -> bool:
    lowered_agent = agent_name.lower()
    if "safari" not in lowered_agent:
        return False
    return any(url.lower().startswith(("http://", "https://")) for url in (data_url, origin_url))


def collect_quarantine_events(user_root: Path) -> Iterable[ArtifactRecord]:
    path = user_root.joinpath(*QUARANTINE_DB)
    if not path.is_file():
        return
    database_copy = DatabaseCopy()
    errors: list[Exception] = []
    rows = extract_quarantine_rows(path, errors=errors, database_copy=database_copy)
    source_hashes = copied_sha256(database_copy)
    yield from unreadable_database_records(path, errors)
    for index, row in enumerate(rows):
        yield ArtifactRecord(
            provider=MacOsSystemArtifactsProvider.name,
            artifact_type="macos-quarantine-event",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "macos-quarantine-events",
                "parser_version": PARSER_VERSION,
                "coverage_status": "parsed",
                "reportability": "triage",
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                **database_copy.citation(),
                "source_index": index,
                "user": user_root.name,
                **row,
            },
        )


def extract_quarantine_rows(
    path: Path, *, errors: list[Exception] | None = None, database_copy: DatabaseCopy | None = None
) -> list[dict[str, object]]:
    """Rows of one private copy, which ``database_copy`` then describes; a failed read is added to ``errors``."""
    try:
        with open_sqlite_snapshot(path, database_copy=database_copy) as connection:
            if not sqlite_table_exists(connection, "LSQuarantineEvent"):
                return []
            rows = []
            for row in connection.execute(
                """
                SELECT
                    rowid AS source_row_id,
                    LSQuarantineTimeStamp AS timestamp,
                    LSQuarantineAgentName AS agent_name,
                    LSQuarantineDataURLString AS data_url,
                    LSQuarantineOriginURLString AS origin_url,
                    LSQuarantineSenderName AS sender_name
                FROM LSQuarantineEvent
                ORDER BY LSQuarantineTimeStamp DESC
                """
            ):
                rows.append(
                    {
                        "source_row_id": row["source_row_id"],
                        "timestamp": isoformat_from_macos_absolute(row["timestamp"]),
                        "agent_name": row["agent_name"] or "",
                        "data_url": row["data_url"] or "",
                        "origin_url": row["origin_url"] or "",
                        "sender_name": row["sender_name"] or "",
                    }
                )
            return rows
    except (sqlite3.DatabaseError, OSError) as exc:
        if errors is not None:
            errors.append(exc)
        return []


def collect_tcc_permissions(path: Path, *, owner: str, scope: str) -> Iterable[ArtifactRecord]:
    if not path.is_file():
        return
    database_copy = DatabaseCopy()
    errors: list[Exception] = []
    rows = extract_tcc_rows(path, errors=errors, database_copy=database_copy)
    source_hashes = copied_sha256(database_copy)
    yield from unreadable_database_records(path, errors)
    for index, row in enumerate(rows):
        flags = tcc_risk_flags(row)
        yield ArtifactRecord(
            provider=MacOsSystemArtifactsProvider.name,
            artifact_type="macos-tcc-permission",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "macos-tcc-db",
                "parser_version": PARSER_VERSION,
                "coverage_status": "parsed",
                "reportability": "triage",
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                **database_copy.citation(),
                "source_index": index,
                "owner": owner,
                "scope": scope,
                **row,
                "risk_flags": flags,
                "risk_score": tcc_risk_score(flags),
            },
        )


def extract_tcc_rows(
    path: Path, *, errors: list[Exception] | None = None, database_copy: DatabaseCopy | None = None
) -> list[dict[str, object]]:
    """Rows of one private copy, which ``database_copy`` then describes; a failed read is added to ``errors``."""
    try:
        with open_sqlite_snapshot(path, database_copy=database_copy) as connection:
            if not sqlite_table_exists(connection, "access"):
                return []
            columns = table_columns(connection, "access")
            selected_columns = [
                column
                for column in (
                    "service",
                    "client",
                    "client_type",
                    "auth_value",
                    "auth_reason",
                    "auth_version",
                    "allowed",
                    "prompt_count",
                    "indirect_object_identifier",
                    "flags",
                    "last_modified",
                )
                if column in columns
            ]
            if not selected_columns:
                return []
            rows = []
            query = f"SELECT {', '.join(selected_columns)} FROM access ORDER BY service ASC, client ASC"
            for row in connection.execute(query):
                normalized = {column: normalize_sqlite_value(row[column]) for column in selected_columns}
                auth_value = normalized.get("auth_value")
                allowed = normalized.get("allowed")
                rows.append(
                    {
                        "service": str(normalized.get("service") or ""),
                        "client": str(normalized.get("client") or ""),
                        "client_type": normalized.get("client_type", ""),
                        "auth_value": auth_value,
                        "allowed": allowed_from_tcc(auth_value=auth_value, allowed=allowed),
                        "auth_reason": normalized.get("auth_reason", ""),
                        "auth_version": normalized.get("auth_version", ""),
                        "prompt_count": normalized.get("prompt_count", ""),
                        "indirect_object_identifier": str(normalized.get("indirect_object_identifier") or ""),
                        "flags": normalized.get("flags", ""),
                        "last_modified_at": isoformat_from_unix_seconds(normalized.get("last_modified")),
                    }
                )
            return rows
    except (sqlite3.DatabaseError, OSError) as exc:
        if errors is not None:
            errors.append(exc)
        return []


def copied_sha256(database_copy: DatabaseCopy) -> dict[str, str]:
    """The SHA-256 of the copied database, as this provider's rows cite a file."""
    return {"sha256": database_copy.hashes["sha256"]} if database_copy.hashes else {}


def table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {row["name"].lower() for row in connection.execute(f"PRAGMA table_info({table})") if row["name"].isascii()}


def normalize_sqlite_value(value: object) -> object:
    if isinstance(value, bytes):
        return value.hex()
    return value


def allowed_from_tcc(*, auth_value: object, allowed: object) -> bool | str:
    """``access.auth_value`` (macOS 11): 0 denied, 1 unknown, 2 allowed, 3 limited; ``allowed`` (0 / 1) before.
    A missing or undefined value is ``"unknown"``, never a denial."""
    if auth_value not in (None, ""):
        try:
            return TCC_AUTH_VALUES.get(int(auth_value), "unknown")
        except (TypeError, ValueError, OverflowError):
            return "unknown"
    if allowed not in (None, ""):
        try:
            return bool(int(allowed))
        except (TypeError, ValueError, OverflowError):
            return "unknown"
    return "unknown"


def isoformat_from_unix_seconds(value: object) -> str:
    if value in (None, "", 0):
        return ""
    try:
        return dt.datetime.fromtimestamp(float(value), tz=dt.timezone.utc).isoformat()
    except (OSError, OverflowError, TypeError, ValueError):
        return ""


def tcc_risk_flags(row: dict[str, object]) -> list[str]:
    flags: list[str] = []
    service = str(row.get("service") or "")
    client = str(row.get("client") or "")
    if service in HIGH_VALUE_TCC_SERVICES:
        flags.append("high-value-privacy-permission")
    if row.get("allowed") is True:
        flags.append("permission-allowed")
    lowered_client = client.lower()
    if lowered_client.startswith("/users/") or "/users/" in lowered_client:
        flags.append("user-writable-client-path")
    if "osascript" in lowered_client or "python" in lowered_client or "sh" == Path(lowered_client).name:
        flags.append("scriptable-client")
    return flags


def tcc_risk_score(flags: list[str]) -> int:
    weights = {
        "high-value-privacy-permission": 25,
        "permission-allowed": 20,
        "user-writable-client-path": 20,
        "scriptable-client": 15,
    }
    return min(sum(weights.get(flag, 5) for flag in flags), 100)


def collect_launch_agents(user_root: Path) -> Iterable[ArtifactRecord]:
    for relative_parts in LAUNCH_AGENT_DIRS[:1]:
        yield from collect_launch_agent_dir(user_root.joinpath(*relative_parts), owner=user_root.name)


def collect_system_launch_agents(root: Path) -> Iterable[ArtifactRecord]:
    for relative_parts in LAUNCH_AGENT_DIRS:
        yield from collect_launch_agent_dir(root.joinpath(*relative_parts), owner="system")


def collect_launch_agent_dir(path: Path, *, owner: str) -> Iterable[ArtifactRecord]:
    if not path.is_dir():
        return
    for plist_path in sorted(path.glob("*.plist"), key=lambda item: str(item).lower()):
        source = hashed_source_or_refusal(MacOsSystemArtifactsProvider.name, plist_path, algorithms=("sha256",))
        if isinstance(source, ArtifactRecord):
            yield source
            continue
        data, source_hashes = source.read(), source.hashes
        details, error = parse_launch_agent_plist(data)
        if error:
            # WHY: evidence completeness: a plist launchd may load but this reader cannot is said, and what it would
            # start stays unknown instead of "not at load, no program".
            yield failed_source_record(
                MacOsSystemArtifactsProvider.name,
                plist_path.resolve(),
                f"launchd 설정 {plist_path.name}을(를) 해석하지 못해 자동 시작 여부와 실행 프로그램을 알 수 없습니다({error}). "
                "원본 파일을 plutil -p 등으로 직접 확인하세요.",
                reason="plist-unreadable",
                source_hashes=source_hashes,
            )
        unknown = None if error else False
        yield ArtifactRecord(
            provider=MacOsSystemArtifactsProvider.name,
            artifact_type="macos-launch-agent",
            path=str(plist_path.resolve()),
            supported=True,
            details={
                "parser": "macos-launch-agent-plist",
                "parser_version": PARSER_VERSION,
                "coverage_status": "unreadable" if error else "parsed" if details else "inventory",
                "reportability": "triage",
                "source_path": str(plist_path.resolve()),
                "source_hashes": source_hashes,
                "owner": owner,
                "label": plist_text(details.get("Label")) or plist_path.stem,
                "program": plist_text(details.get("Program")),
                "program_arguments": list_strings(details.get("ProgramArguments")),
                "run_at_load": bool(details["RunAtLoad"]) if "RunAtLoad" in details else unknown,
                "start_conditions": launch_start_conditions(details),
                "disabled": bool(details["Disabled"]) if "Disabled" in details else unknown,
                "run_as_user": str(details.get("UserName") or ""),
                **file_modified(plist_path).fields("modified_at"),
            },
        )


def launch_start_conditions(details: Mapping[str, object]) -> list[str]:
    """The keys that make launchd start the job by itself (launchd.plist(5)); KeepAlive starts it at load too."""
    return [key for key in LAUNCH_START_KEYS if details.get(key)]


def collect_macos_native_inventory(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        relative_parts = path.relative_to(root).parts
        target = macos_native_target(relative_parts, path)
        if target is None:
            continue
        artifact_type, parser_name = target
        record = build_macos_native_record(root, path, artifact_type=artifact_type, parser_name=parser_name)
        yield record
        # WHY: evidence completeness: a volume may hold nothing but this folder, and a row without events does not say that
        # its log could not be read. The logs are named by their last event in hexadecimal digits.
        if record.artifact_type == "macos-fsevents-file" and re.fullmatch(r"[0-9a-fA-F]+", path.name):
            if record.details.get("fsevents_status") != "parsed" and not record.details.get("fsevents_record_count"):
                yield failed_source_record(
                    MacOsSystemArtifactsProvider.name,
                    path.resolve(),
                    f"FSEvents 기록 {path.name}에서 변경 기록을 하나도 읽지 못했습니다. 파일이 손상됐는지 원본에서 확인하세요.",
                    reason="fsevents-unreadable",
                    source_hashes=record.details["source_hashes"],
                )
    for snapshot_path in iter_apfs_snapshot_hints(root):
        yield build_apfs_snapshot_hint(root, snapshot_path)


def macos_native_target(relative_parts: tuple[str, ...], path: Path) -> tuple[str, str] | None:
    lowered_parts = tuple(part.lower() for part in relative_parts)
    suffix = path.suffix.lower()
    for artifact_type, parser_name, required_parts, suffixes in MACOS_NATIVE_TARGETS:
        required = tuple(part.lower() for part in required_parts)
        if not contains_path_sequence(lowered_parts, required):
            continue
        if suffix in suffixes or path.name.lower() in suffixes:
            return artifact_type, parser_name
    return None


def build_macos_native_record(root: Path, path: Path, *, artifact_type: str, parser_name: str) -> ArtifactRecord:
    stat_result = path.stat()
    source = hashed_source_or_refusal(
        MacOsSystemArtifactsProvider.name, path, algorithms=("sha256",), retain=NATIVE_SCAN_LIMIT
    )
    if isinstance(source, ArtifactRecord):
        return source
    blob, source_hashes = source.read(), source.hashes
    decoded = decode_fsevents(blob, limit=NATIVE_SCAN_LIMIT) if artifact_type == "macos-fsevents-file" else None
    # WHY: format rule: a .fseventsd log is gzip-compressed, so text found in its raw bytes is chance, not evidence.
    strings = decoded[1] if decoded else extract_macos_strings(blob)
    path_candidates = regex_candidates(strings, MACOS_PATH_RE)
    url_candidates = regex_candidates(strings, URL_RE)
    risk_flags = macos_native_risk_flags(strings)
    return ArtifactRecord(
        provider=MacOsSystemArtifactsProvider.name,
        artifact_type=artifact_type,
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": parser_name,
            "parser_version": PARSER_VERSION,
            "coverage_status": "fsevents-records" if decoded else "native-bounded-string-pivot",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_relative_path": path.relative_to(root).as_posix(),
            "source_hashes": source_hashes,
            "source_format": path.suffix.lower().lstrip(".") or path.name,
            "size": stat_result.st_size,
            **file_modified(path).fields("modified_at"),
            "scan_bytes": len(blob),
            "extracted_string_count": len(strings),
            "string_samples": strings[:40],
            "path_candidates": path_candidates[:50],
            "url_candidates": url_candidates[:50],
            "risk_flags": risk_flags,
            "risk_score": min(len(risk_flags) * 15, 100),
            **(decoded[0] if decoded else {}),
            "validation_required": True,
            "validation_guidance": "Native macOS rows are bounded inventory/string pivots for search and review; validate final Unified Log, Spotlight, FSEvents, and APFS snapshot claims with dedicated macOS tooling.",
        },
    )


def iter_apfs_snapshot_hints(root: Path) -> Iterable[Path]:
    hint_names = {".snapshots", "com.apple.timemachine.localsnapshots", "snapshots"}
    for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
        lowered = path.name.lower()
        parent_blob = str(path.parent).lower()
        if lowered in hint_names or "localsnapshot" in lowered or "apfs" in lowered and "snapshot" in parent_blob:
            yield path


def build_apfs_snapshot_hint(root: Path, path: Path) -> ArtifactRecord:
    return ArtifactRecord(
        provider=MacOsSystemArtifactsProvider.name,
        artifact_type="macos-apfs-snapshot-hint",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "macos-apfs-snapshot-hint",
            "parser_version": PARSER_VERSION,
            "coverage_status": "filesystem-hint",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_relative_path": path.relative_to(root).as_posix(),
            "source_hashes": file_hashes(path) if path.is_file() else {},
            "is_directory": path.is_dir(),
            **(folder_modified(path) if path.is_dir() else file_modified(path)).fields("modified_at"),
            "validation_required": True,
            "validation_guidance": "APFS snapshot hints identify exported snapshot metadata/paths only; validate snapshot mount state and provenance with diskutil/apfs tooling.",
        },
    )


def contains_path_sequence(parts: tuple[str, ...], required: tuple[str, ...]) -> bool:
    if not required:
        return True
    return any(parts[index : index + len(required)] == required for index in range(len(parts) - len(required) + 1))


def extract_macos_strings(blob: bytes, *, min_chars: int = 4, limit: int = 250) -> list[str]:
    strings: list[str] = []
    for pattern, encoding in ((rb"[\x20-\x7e]{4,}", "utf-8"), (rb"(?:[\x20-\x7e]\x00){4,}", "utf-16le")):
        for match in re.finditer(pattern, blob):
            text = match.group(0).decode(encoding, errors="ignore").strip("\x00\r\n\t ")
            if text and text not in strings:
                strings.append(text)
                if len(strings) >= limit:
                    return strings
    return strings


def macos_native_risk_flags(strings: list[str]) -> list[str]:
    blob = "\n".join(strings).lower()
    return [f"macos-string:{term.strip()}" for term in MACOS_SUSPICIOUS_TERMS if term in blob]


def parse_launch_agent_plist(data: bytes) -> tuple[dict[str, object], str]:
    """The top dictionary of a launchd plist, and why it could not be read ("" when it was)."""
    error = ""
    # WHY: format rule (CFPropertyList, which launchd uses): white space before the XML header is accepted.
    for candidate in dict.fromkeys((data, data.lstrip())):
        try:
            payload = plistlib.loads(candidate)
        except (ValueError, LookupError, AttributeError, RecursionError, ExpatError) as exc:
            error = error or f"{type(exc).__name__}: {str(exc)[:200]}"
            continue
        return (payload, "") if isinstance(payload, dict) else ({}, f"top level is {type(payload).__name__}, not a dictionary")
    return {}, error


def list_strings(value: object) -> list[str]:
    if isinstance(value, list):
        return [text for item in value if (text := plist_text(item)) or isinstance(item, str)]
    return [text] if (text := plist_text(value)) else []


def isoformat_from_macos_absolute(value: object) -> str:
    if value in (None, ""):
        return ""
    try:
        return (MACOS_EPOCH + dt.timedelta(seconds=float(value))).isoformat()
    except (TypeError, ValueError, OverflowError):
        return ""
