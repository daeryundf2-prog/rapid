"""Chromium bookmark, session, extension and account rows."""

from __future__ import annotations

import re
import stat
from collections.abc import Mapping
from pathlib import Path

from ....core.evidence_json import evidence_json
from ....core.models import ArtifactRecord
from ..._shared import JSON_READ_ERRORS, mapping_field
from ..common import isoformat_from_timestamp
from .chromium_autofill import chromium_login_reader, chromium_web_data_reader
from .chromium_history import (
    chromium_favicon_reader,
    chromium_history_row_reader,
    chromium_shortcut_reader,
    chromium_top_sites_reader,
)
from .cookies import chromium_cookie_reader
from .row_records import (
    BrowserRowContext,
    browser_parse_error_record,
    browser_row_record,
    browser_sqlite_rows,
    read_profile_json,
)
from .values import (
    browser_int,
    chromium_transition_profile,
    webkit_micros_to_iso,
)

CHROMIUM_EXTENSION_LOCATIONS = {
    0: "INVALID",
    1: "INTERNAL",
    2: "EXTERNAL_PREF",
    3: "EXTERNAL_REGISTRY",
    4: "UNPACKED",
    5: "COMPONENT",
    6: "EXTERNAL_PREF_DOWNLOAD",
    7: "EXTERNAL_POLICY_DOWNLOAD",
    8: "COMMAND_LINE",
    9: "EXTERNAL_POLICY",
    10: "EXTERNAL_COMPONENT",
}
SNSS_MAGIC = b"SNSS"
MAX_SNSS_FILE_BYTES = 64 * 1024 * 1024


def chromium_bookmark_rows(context: BrowserRowContext, path: Path, errors: list[ArtifactRecord]) -> list[ArtifactRecord]:
    payload = read_profile_json(context, path, errors)
    if payload is None:
        return []
    roots = payload.get("roots")
    if not isinstance(roots, Mapping):
        return []
    source = path.resolve()
    records: list[ArtifactRecord] = []

    def walk(node: object, folder: list[str], root_name: str) -> None:
        if not isinstance(node, Mapping):
            return
        if node.get("type") == "url":
            added = webkit_micros_to_iso(node.get("date_added"))
            records.append(
                browser_row_record(
                    context,
                    "browser-bookmark",
                    source,
                    timestamp=added,
                    timestamp_kind="added",
                    source_table=f"roots.{root_name}",
                    source_row_id=str(node.get("id") or ""),
                    fields={
                        "name": str(node.get("name") or ""),
                        "url": str(node.get("url") or ""),
                        "folder": "/".join(folder),
                        "date_added": added,
                        "date_last_used": webkit_micros_to_iso(node.get("date_last_used")),
                        "guid": str(node.get("guid") or ""),
                    },
                )
            )
            return
        name = str(node.get("name") or "")
        children = node.get("children")
        if isinstance(children, list):
            for child in children:
                walk(child, [*folder, name] if name else folder, root_name)

    for root_name, node in roots.items():
        walk(node, [], str(root_name))
    return records


def snss_read_string(data: bytes, offset: int, end: int, *, wide: bool) -> tuple[str, int] | None:
    if offset + 4 > end:
        return None
    length = int.from_bytes(data[offset : offset + 4], "little", signed=True)
    offset += 4
    if length < 0:
        return None
    byte_length = length * 2 if wide else length
    if offset + byte_length > end:
        return None
    raw = data[offset : offset + byte_length]
    offset += (byte_length + 3) & ~3
    text = raw.decode("utf-16-le" if wide else "utf-8", errors="replace")
    return text, offset


def snss_parse_navigation(payload: bytes) -> dict[str, object] | None:
    """Decode a SerializedNavigationEntry pickle (UpdateTabNavigation)."""

    if len(payload) < 16:
        return None
    pickle_size = int.from_bytes(payload[0:4], "little")
    end = min(len(payload), 4 + pickle_size)
    tab_id = int.from_bytes(payload[4:8], "little", signed=True)
    index = int.from_bytes(payload[8:12], "little", signed=True)
    url_part = snss_read_string(payload, 12, end, wide=False)
    if url_part is None:
        return None
    url, offset = url_part
    if not re.match(r"^[a-z][a-z0-9+.-]*:", url):
        return None
    title_part = snss_read_string(payload, offset, end, wide=True)
    title = ""
    timestamp = None
    if title_part is not None:
        title, offset = title_part
        state = snss_read_string(payload, offset, end, wide=False)
        if state is not None:
            offset = state[1]
            if offset + 8 <= end:
                transition = int.from_bytes(payload[offset : offset + 4], "little")
                offset += 8  # transition + type_mask
                referrer = snss_read_string(payload, offset, end, wide=False)
                if referrer is not None and offset + 4 <= end:
                    offset = referrer[1] + 4  # referrer policy
                    original = snss_read_string(payload, offset, end, wide=False)
                    if original is not None:
                        offset = original[1] + 4  # is_overriding_user_agent
                        if offset + 8 <= end:
                            raw_time = int.from_bytes(payload[offset : offset + 8], "little", signed=True)
                            candidate = webkit_micros_to_iso(raw_time)
                            if candidate and "2000-01-01" <= candidate[:10] <= "2100-12-31":
                                timestamp = candidate
                return {
                    "tab_id": tab_id,
                    "navigation_index": index,
                    "url": url,
                    "title": title,
                    "timestamp": timestamp,
                    **chromium_transition_profile(transition),
                }
    return {"tab_id": tab_id, "navigation_index": index, "url": url, "title": title, "timestamp": timestamp}


def snss_navigations(data: bytes) -> tuple[dict[tuple[int, int, str], dict[str, object]], int, dict[str, object]]:
    """Last navigation per position and URL, completed command count and any unread tail."""
    navigations: dict[tuple[int, int, str], dict[str, object]] = {}
    offset = 8
    command_count = 0
    while offset + 2 <= len(data):
        size = int.from_bytes(data[offset : offset + 2], "little")
        if size == 0 or offset + 2 + size > len(data):
            break
        command_id = data[offset + 2]
        payload = data[offset + 3 : offset + 2 + size]
        offset += 2 + size
        command_count += 1
        if command_id not in (1, 6):
            continue
        navigation = snss_parse_navigation(payload)
        if navigation is None:
            continue
        navigation["command_id"] = command_id
        key = (int(navigation["tab_id"]), int(navigation["navigation_index"]), str(navigation["url"]))
        navigations[key] = navigation
    issue: dict[str, object] = {}
    if offset != len(data):
        reason = "truncated-header" if len(data) < 8 else "truncated-size" if offset + 2 > len(data) else "zero-length" if not size else "truncated-command"
        issue = {"snss_parse_status": "partial", "snss_unread_offset": min(offset, len(data)), "snss_issue": reason}
    return navigations, command_count, issue


def chromium_session_rows(context: BrowserRowContext, profile_dir: Path, errors: list[ArtifactRecord]) -> list[ArtifactRecord]:
    candidates: list[Path] = []
    sessions_dir = profile_dir / "Sessions"
    if sessions_dir.is_dir():
        candidates.extend(sorted(path for path in sessions_dir.iterdir() if path.is_file()))
    for legacy in ("Current Session", "Last Session", "Current Tabs", "Last Tabs"):
        if (profile_dir / legacy).is_file():
            candidates.append(profile_dir / legacy)
    records: list[ArtifactRecord] = []
    for path in candidates:
        source = path.resolve()
        try:
            if path.stat().st_size > MAX_SNSS_FILE_BYTES:
                errors.append(browser_parse_error_record(context, source, reason="세션 파일이 너무 큼(파싱 생략)"))
                continue
            data = path.read_bytes()
        except OSError as exc:
            errors.append(browser_parse_error_record(context, source, reason="세션 파일을 읽을 수 없음", error=exc))
            continue
        if data[:4] != SNSS_MAGIC:
            continue
        name = path.name
        kind = name.split("_", 1)[0] if "_" in name else name
        file_created = webkit_micros_to_iso(name.rsplit("_", 1)[1]) if "_" in name else None
        navigations, command_count, issue = snss_navigations(data)
        if issue and not navigations:
            error = browser_parse_error_record(context, source, reason="SNSS 명령을 끝까지 읽지 못함")
            error.details.update(issue)
            errors.append(error)
        for (tab_id, index, url), navigation in navigations.items():
            records.append(
                browser_row_record(
                    context,
                    "browser-session-tab",
                    source,
                    timestamp=navigation.get("timestamp"),
                    timestamp_kind="navigated",
                    source_table=f"snss:{kind}",
                    source_row_id=f"{tab_id}:{index}",
                    fields={
                        "session_file": name,
                        "session_kind": kind,
                        "session_file_created_at": file_created,
                        "tab_id": tab_id,
                        "navigation_index": index,
                        "url": url,
                        "title": navigation.get("title") or "",
                        "transition_core": navigation.get("transition_core", ""),
                        "command_id": navigation.get("command_id"),
                        "snss_command_count": command_count,
                        **issue,
                        "parse_note": (
                            f"SNSS 일부 판독, 바이트 {issue['snss_unread_offset']}에서 중단 ({issue['snss_issue']})"
                            if issue else "SNSS 탐색 항목(마지막 갱신 기준 중복 제거)"
                        ),
                    },
                )
            )
    return records


LOCALE_NAME = re.compile(r"[A-Za-z0-9_-]{2,32}")


def resolve_extension_message(value: object, extension_dir: Path, default_locale: str) -> str:
    text = str(value or "")
    match = re.fullmatch(r"__MSG_(\w+)__", text)
    if not match:
        return text
    key = match.group(1).lower()
    # WHY: ``default_locale`` is evidence text and must be a locale name of the format.
    locales = [default_locale, "ko", "en", "en_US"] if LOCALE_NAME.fullmatch(default_locale) else ["ko", "en", "en_US"]
    for locale in locales:
        messages = extension_dir / "_locales" / locale / "messages.json"
        try:
            payload = evidence_json(messages.read_text(encoding="utf-8-sig"))
        except (OSError, *JSON_READ_ERRORS):
            continue
        if isinstance(payload, Mapping):
            for name, entry in payload.items():
                if str(name).lower() == key and isinstance(entry, Mapping):
                    return str(entry.get("message") or text)
    return text


def chromium_extension_settings(
    context: BrowserRowContext, profile_dir: Path, errors: list[ArtifactRecord]
) -> tuple[dict[str, Mapping[str, object]], dict[str, tuple[str, str]]]:
    """``extensions.settings`` entries by extension id, and the preferences file and key each came from."""
    settings: dict[str, Mapping[str, object]] = {}
    settings_source: dict[str, tuple[str, str]] = {}
    for name in ("Secure Preferences", "Preferences"):
        path = profile_dir / name
        if not path.is_file():
            continue
        # Preferences anomalies (null fill, bad JSON) are reported once by
        # chromium_preferences_rows, so they go to a throwaway sink here.
        payload = read_profile_json(context, path, errors if name == "Secure Preferences" else [])
        extensions = payload.get("extensions") if isinstance(payload, Mapping) else None
        # WHY: format: Opera keeps its extensions under ``opsettings``.
        for table in ("settings", "opsettings"):
            entries = extensions.get(table) if isinstance(extensions, Mapping) else None
            if not isinstance(entries, Mapping):
                continue
            for extension_id, entry in entries.items():
                if not isinstance(entry, Mapping):
                    continue
                # WHY: format: Opera lists its whole block list there; such an entry is no installed extension.
                if table == "opsettings" and set(entry) == {"blacklist_state"}:
                    continue
                known = settings.get(str(extension_id))
                # A Secure Preferences stub (state/permissions only) must not hide a fuller
                # Preferences entry that still carries the manifest.
                if known is None or (not isinstance(known.get("manifest"), Mapping) and isinstance(entry.get("manifest"), Mapping)):
                    settings[str(extension_id)] = entry
                    settings_source[str(extension_id)] = (str(path.resolve()), f"extensions.{table}")
    return settings, settings_source


def extension_version_key(manifest_path: Path) -> tuple[tuple[int, ...], tuple[int, ...], Path]:
    """Order of ``Extensions/<id>/<version>_<n>/manifest.json``: dot-separated numbers, not text (10.0 after 9.0)."""
    version, _, install = manifest_path.parent.name.partition("_")
    numbers, installs = (tuple(int(part) if part.isdecimal() else 0 for part in text.split(".")) for text in (version, install))
    return numbers, installs, manifest_path


def installed_extension_manifests(
    context: BrowserRowContext, profile_dir: Path, errors: list[ArtifactRecord]
) -> dict[str, tuple[Path, Mapping[str, object]]]:
    """``manifest.json`` path and content by extension id, from the Extensions folder; the newest version wins."""
    manifests: dict[str, tuple[Path, Mapping[str, object]]] = {}
    extensions_dir = profile_dir / "Extensions"
    if extensions_dir.is_dir():
        for manifest_path in sorted(extensions_dir.glob("*/*/manifest.json"), key=extension_version_key):
            try:
                manifest = evidence_json(manifest_path.read_text(encoding="utf-8-sig"))
            except (OSError, *JSON_READ_ERRORS) as exc:
                errors.append(browser_parse_error_record(context, manifest_path.resolve(), reason="확장 manifest.json 파싱 실패", error=exc))
                continue
            if isinstance(manifest, Mapping):
                manifests[manifest_path.parent.parent.name] = (manifest_path, manifest)
    return manifests


def chromium_extension_rows(context: BrowserRowContext, profile_dir: Path, errors: list[ArtifactRecord]) -> list[ArtifactRecord]:
    settings, settings_source = chromium_extension_settings(context, profile_dir, errors)
    manifests = installed_extension_manifests(context, profile_dir, errors)
    records: list[ArtifactRecord] = []
    for extension_id in sorted(set(settings) | set(manifests)):
        entry = settings.get(extension_id, {})
        manifest_path, manifest = manifests.get(extension_id, (None, {}))
        if not manifest and isinstance(entry.get("manifest"), Mapping):
            manifest = entry["manifest"]  # type: ignore[assignment]
        extension_dir = manifest_path.parent if manifest_path else profile_dir
        default_locale = str(manifest.get("default_locale") or "")
        permissions: list[str] = []
        for key in ("permissions", "optional_permissions", "host_permissions"):
            value = manifest.get(key)
            if isinstance(value, list):
                permissions.extend(str(item) for item in value if isinstance(item, str))
        active_api = mapping_field(entry, "active_permissions").get("api")
        install_raw = entry.get("first_install_time") or entry.get("install_time")
        location = browser_int(entry.get("location"))
        settings_path, settings_table = settings_source.get(extension_id, ("", ""))
        source = manifest_path.resolve() if manifest_path else Path(settings_path or profile_dir)
        records.append(
            browser_row_record(
                context,
                "browser-extension",
                source,
                timestamp=webkit_micros_to_iso(install_raw),
                timestamp_kind="installed",
                source_table=settings_table if entry else "manifest.json",
                source_row_id=extension_id,
                fields={
                    "extension_id": extension_id,
                    "name": resolve_extension_message(manifest.get("name"), extension_dir, default_locale),
                    "version": str(manifest.get("version") or ""),
                    "description": resolve_extension_message(manifest.get("description"), extension_dir, default_locale)[:300],
                    "manifest_version": browser_int(manifest.get("manifest_version")),
                    "permissions": sorted(set(permissions)),
                    "active_api_permissions": sorted({str(item) for item in active_api}) if isinstance(active_api, list) else [],
                    "install_time": webkit_micros_to_iso(install_raw),
                    "last_update_time": webkit_micros_to_iso(entry.get("last_update_time")),
                    "from_webstore": bool(entry.get("from_webstore")) if "from_webstore" in entry else None,
                    "location": location,
                    "location_name": CHROMIUM_EXTENSION_LOCATIONS.get(location, "") if location is not None else "",
                    "state": browser_int(entry.get("state")),
                    "disable_reasons": entry.get("disable_reasons") if isinstance(entry.get("disable_reasons"), (int, list)) else None,
                    "was_installed_by_default": bool(entry.get("was_installed_by_default")),
                    "on_disk": manifest_path is not None,
                    "manifest_path": str(manifest_path.resolve()) if manifest_path else "",
                    "settings_source": settings_path,
                    "settings_keys": sorted(str(key) for key in entry),
                    "settings_residual_only": bool(entry) and not manifest and install_raw is None,
                    "name_source": (
                        "extensions-dir-manifest"
                        if manifest_path
                        else "preferences-embedded-manifest"
                        if manifest
                        else "unavailable-settings-stub"
                    ),
                    "name_unavailable_reason": (
                        ""
                        if manifest
                        else "Preferences/Secure Preferences에 manifest가 없고 Extensions 폴더에도 해당 ID가 없습니다(상태 값만 남은 항목)."
                    ),
                },
            )
        )
    return records


def chromium_account_fields(payload: Mapping[str, object]) -> list[dict[str, object]]:
    accounts: list[dict[str, object]] = []
    info = payload.get("account_info")
    if isinstance(info, list):
        for entry in info:
            if isinstance(entry, Mapping):
                accounts.append(
                    {
                        "email": str(entry.get("email") or ""),
                        "full_name": str(entry.get("full_name") or ""),
                        "account_id": str(entry.get("account_id") or entry.get("gaia") or ""),
                        "account_source": "account_info",
                    }
                )
    google = payload.get("google")
    services = google.get("services") if isinstance(google, Mapping) else None
    if isinstance(services, Mapping):
        username = services.get("last_username") or services.get("username")
        if username:
            accounts.append({"email": str(username), "full_name": "", "account_id": str(services.get("last_gaia_id") or ""), "account_source": "google.services"})
    return accounts


def chromium_preferences_rows(context: BrowserRowContext, profile_dir: Path, errors: list[ArtifactRecord]) -> list[ArtifactRecord]:
    path = profile_dir / "Preferences"
    if not path.is_file():
        return []
    payload = read_profile_json(context, path, errors)
    if payload is None:
        return []
    source = path.resolve()
    profile = mapping_field(payload, "profile")
    sync = mapping_field(payload, "sync")
    accounts = chromium_account_fields(payload)
    created = webkit_micros_to_iso(profile.get("creation_time"))
    return [
        browser_row_record(
            context,
            "browser-profile-account",
            source,
            timestamp=created,
            timestamp_kind="profile-created",
            source_table="Preferences",
            source_row_id="profile",
            fields={
                "profile_name": str(profile.get("name") or ""),
                "accounts": accounts,
                "account_emails": sorted({str(item["email"]) for item in accounts if item.get("email")}),
                "sync_has_setup_completed": sync.get("has_setup_completed"),
                "sync_requested": sync.get("requested"),
                "sync_keep_everything_synced": sync.get("keep_everything_synced"),
                "profile_exit_type": str(profile.get("exit_type") or ""),
            },
        )
    ]


def chromium_local_state_rows(
    *, provider: str, user: str, browser: str, user_data_root: Path
) -> list[ArtifactRecord]:
    path = user_data_root / "Local State"
    context = BrowserRowContext(provider=provider, user=user, browser=browser, profile="")
    if not path.is_file():
        return []
    errors: list[ArtifactRecord] = []
    payload = read_profile_json(context, path, errors)
    if payload is None:
        return errors
    profile = payload.get("profile")
    cache = profile.get("info_cache") if isinstance(profile, Mapping) else None
    records: list[ArtifactRecord] = []
    if isinstance(cache, Mapping):
        for profile_dir_name, entry in cache.items():
            if not isinstance(entry, Mapping):
                continue
            row_context = BrowserRowContext(provider=provider, user=user, browser=browser, profile=str(profile_dir_name))
            active = webkit_micros_to_iso(entry.get("active_time")) if isinstance(entry.get("active_time"), (int, str)) else None
            if active is None and isinstance(entry.get("active_time"), float):
                active = isoformat_from_timestamp(entry["active_time"])
            records.append(
                browser_row_record(
                    row_context,
                    "browser-profile-account",
                    path.resolve(),
                    timestamp=active,
                    timestamp_kind="profile-last-active",
                    source_table="Local State:profile.info_cache",
                    source_row_id=str(profile_dir_name),
                    fields={
                        "profile_name": str(entry.get("name") or entry.get("shortcut_name") or ""),
                        "account_emails": [str(entry["user_name"])] if entry.get("user_name") else [],
                        "gaia_name": str(entry.get("gaia_name") or ""),
                        "gaia_id": str(entry.get("gaia_id") or ""),
                        "edge_account_type": entry.get("edge_account_type"),
                        "is_using_default_name": entry.get("is_using_default_name"),
                    },
                )
            )
    return records


def collect_chromium_profile_rows(
    *, provider: str, user: str, browser: str, profile: str, profile_dir: Path
) -> list[ArtifactRecord]:
    context = BrowserRowContext(provider=provider, user=user, browser=browser, profile=profile)
    records: list[ArtifactRecord] = []
    errors: list[ArtifactRecord] = []
    history = profile_dir / "History"
    if history.is_file():
        records.extend(browser_sqlite_rows(context, history, errors, chromium_history_row_reader(context)))
    cookie_id = None
    for cookies in (profile_dir / "Network" / "Cookies", profile_dir / "Cookies"):
        try:
            info = cookies.stat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            errors.append(browser_parse_error_record(context, cookies, reason="쿠키 파일 정보 확인 실패", error=exc))
            continue
        # WHY: Unrelated SQLite files can share ID zero when Windows lacks file IDs.
        if not stat.S_ISREG(info.st_mode) or (info.st_ino and cookie_id == (info.st_dev, info.st_ino)):
            continue
        cookie_id = (info.st_dev, info.st_ino)
        records.extend(browser_sqlite_rows(context, cookies, errors, chromium_cookie_reader(context)))
    for name, reader in (
        ("Login Data", chromium_login_reader),
        ("Login Data For Account", chromium_login_reader),
        ("Web Data", chromium_web_data_reader),
        ("Account Web Data", chromium_web_data_reader),
        ("Shortcuts", chromium_shortcut_reader),
        ("Top Sites", chromium_top_sites_reader),
        # 방문 기록을 지워도 Favicons 는 따로 남는다: "어느 사이트에 갔나" 의 마지막 흔적이다.
        ("Favicons", chromium_favicon_reader),
    ):
        if (profile_dir / name).is_file():
            records.extend(browser_sqlite_rows(context, profile_dir / name, errors, reader(context)))
    if (profile_dir / "Bookmarks").is_file():
        records.extend(chromium_bookmark_rows(context, profile_dir / "Bookmarks", errors))
    records.extend(chromium_session_rows(context, profile_dir, errors))
    records.extend(chromium_extension_rows(context, profile_dir, errors))
    records.extend(chromium_preferences_rows(context, profile_dir, errors))
    records.extend(errors)
    return records
