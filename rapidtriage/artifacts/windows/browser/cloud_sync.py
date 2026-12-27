"""Desktop cloud sync database records."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy
from ....core.unread_evidence import note_unknown_start
from ..._shared import normalize_key, quote_sqlite_identifier
from ..._walk import sorted_evidence_files
from ..common import (
    PLAUSIBLE_UNIX_SECONDS,
    evidence_profile_folder,
    isoformat_from_timestamp,
    isoformat_from_webkit_micros,
    open_sqlite_snapshot,
)
from .constants import (
    CLOUD_SYNC_DB_CLIENTS,
    CLOUD_SYNC_DB_NAMES,
    CLOUD_SYNC_PATH_TERMS,
    DESKTOP_CLOUD_SYNC_ROW_LIMIT,
    DESKTOP_CLOUD_SYNC_TABLE_LIMIT,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .values import (
    SQLITE_HEADER,
    WEBKIT_UNIX_OFFSET_SECONDS,
    browser_database_citation,
    browser_unique_preserve_order,
    sqlite_table_columns,
    windows_browser_user_profile,
)


def collect_desktop_cloud_sync_db_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        if not is_cloud_sync_db_candidate(path, root):
            continue
        stat_result = path.stat()
        database_copy = DatabaseCopy()
        schema_inventory = sqlite_sync_schema_inventory(path, database_copy=database_copy)
        profile = windows_browser_user_profile(path, root=root)
        sync_provider = infer_cloud_sync_provider(path, root)
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="desktop-cloud-sync-db",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "desktop-cloud-sync-db-inventory",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_format": "sqlite-or-sync-db",
                **browser_database_citation(path, database_copy),
                "source_profile": profile,
                "sync_provider": sync_provider,
                "sync_db_name": path.name,
                "size": stat_result.st_size,
                "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp_source": "sync_db_file_modified_at",
                "sqlite_schema_inventory": schema_inventory,
                "table_count": schema_inventory.get("table_count", 0),
                "total_row_count": schema_inventory.get("total_row_count", 0),
                "coverage_status": "desktop-cloud-sync-db-schema-inventory",
                "reportability": "triage",
                "parser_confidence": "medium" if schema_inventory.get("opened_readonly") else "low",
                "risk_flags": cloud_sync_risk_flags(sync_provider, schema_inventory),
                "validation_required": True,
                "validation_guidance": (
                    "Desktop cloud sync DB is inventoried for upload/download/delete pivots. Validate provider version, "
                    "schema semantics, deleted-state, sharing state, and account scope before report-grade leakage claims."
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "provider-specific-sync-db-parser-required",
                    "account-scope-and-deleted-state-validation-required",
                    "onedrive-google-drive-known-answer-fixture-required",
                ],
            },
        )
        yield from collect_desktop_cloud_sync_row_candidates(
            path=path,
            schema_inventory=schema_inventory,
            profile=profile,
            sync_provider=sync_provider,
        )


def collect_desktop_cloud_sync_row_candidates(
    *,
    path: Path,
    schema_inventory: Mapping[str, object],
    profile: Mapping[str, object],
    sync_provider: str,
) -> Iterable[ArtifactRecord]:
    tables = schema_inventory.get("tables")
    if not schema_inventory.get("opened_readonly") or not isinstance(tables, list):
        return
    emitted = 0
    database_copy = DatabaseCopy()
    try:
        with open_sqlite_snapshot(path, database_copy=database_copy) as connection:
            citation = browser_database_citation(path, database_copy)
            for table_profile in tables[:DESKTOP_CLOUD_SYNC_TABLE_LIMIT]:
                if emitted >= DESKTOP_CLOUD_SYNC_ROW_LIMIT or not isinstance(table_profile, Mapping):
                    break
                table_name = str(table_profile.get("name") or "")
                columns = [str(column) for column in table_profile.get("columns") or []]
                semantic_hints = [str(hint) for hint in table_profile.get("semantic_hints") or []]
                if not table_name or not columns or not desktop_cloud_sync_row_relevant(semantic_hints):
                    continue
                selected_columns = desktop_cloud_sync_selected_columns(columns)
                if not selected_columns:
                    continue
                sql = (
                    "SELECT rowid, "
                    + ", ".join(quote_sqlite_identifier(column) for column in selected_columns)
                    + f" FROM {quote_sqlite_identifier(table_name)} LIMIT ?"
                )
                try:
                    rows = connection.execute(sql, (DESKTOP_CLOUD_SYNC_ROW_LIMIT - emitted,)).fetchall()
                except sqlite3.Error:
                    continue
                for row in rows:
                    values = {column: normalize_sync_value(row[column]) for column in selected_columns}
                    if not any(values.values()):
                        continue
                    yield ArtifactRecord(
                        provider=PROVIDER_NAME,
                        artifact_type="desktop-cloud-sync-row-candidate",
                        path=str(path.resolve()),
                        supported=True,
                        details={
                            "parser": "desktop-cloud-sync-db-inventory",
                            "parser_version": PARSER_VERSION,
                            "source_path": str(path.resolve()),
                            **citation,
                            "source_profile": dict(profile),
                            "sync_provider": sync_provider,
                            "sync_db_name": path.name,
                            "source_table": table_name,
                            "source_index": emitted,
                            # The SELECT always projects rowid first, so read it
                            # positionally: when a table declares "x INTEGER
                            # PRIMARY KEY", SQLite renames the projected rowid
                            # column to the alias (cursor keys lose "rowid")
                            # and a row["rowid"] lookup raises IndexError.
                            "rowid": row[0],
                            **desktop_cloud_sync_row_details(values, semantic_hints),
                        },
                    )
                    emitted += 1
                    if emitted >= DESKTOP_CLOUD_SYNC_ROW_LIMIT:
                        break
    except (sqlite3.Error, OSError):
        return


def desktop_cloud_sync_row_details(values: Mapping[str, str], semantic_hints: list[str]) -> dict[str, object]:
    """Candidate readings of one sync DB row and the review limits that go with them."""
    return {
        "semantic_hints": semantic_hints,
        "local_path_candidate": first_sync_value(
            values, ("local_path", "path", "file_path", "filepath", "filename", "name")
        ),
        "remote_id_candidate": first_sync_value(
            values, ("resource_id", "remote_id", "item_id", "file_id", "id", "drive_id")
        ),
        "sync_status_candidate": first_sync_value(values, ("sync_status", "status", "state", "syncstate", "operation")),
        "owner_or_account_candidate": first_sync_value(
            values, ("owner_email", "email", "user_email", "account", "owner", "user")
        ),
        "deleted_state_candidate": first_sync_value(
            values, ("deleted", "is_deleted", "trashed", "removed", "delete_state")
        ),
        "timestamp_candidates": sync_timestamp_candidates(values),
        "raw_value_preview": values,
        "cloud_sync_row_review_profile": desktop_cloud_sync_row_profile(values, semantic_hints),
        "coverage_status": "desktop-cloud-sync-row-candidate",
        "reportability": "triage",
        "parser_confidence": "medium",
        "validation_required": True,
        "validation_guidance": (
            "This row is a bounded sync DB candidate. Confirm provider version, account scope, "
            "operation semantics, and source file/MFT/USN/browser corroboration before reporting."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "provider-specific-sync-db-row-semantics-required",
            "upload-delete-share-timestamp-validation-required",
            "trusted-provider-export-diff-required",
        ],
        "risk_flags": cloud_sync_row_risk_flags(values, semantic_hints),
    }


def _client_folder(root: Path) -> Path | None:
    """The folder above the sync client folder that holds the evidence ``root``."""
    names = [part.lower() for part in root.parts]
    for index in range(len(names) - 1, 0, -1):
        if names[index] == "drivefs" or names[index : index + 2] == ["onedrive", "settings"]:
            return Path(*root.parts[:index])
    return None


def evidence_place(path: Path, root: Path) -> str:
    r"""Lower-case ``path`` from the evidence root's own folder on, or from the evidence profile or client folder
    (``DriveFS``, ``OneDrive\settings``) that holds the root.

    A folder above them is the examiner's, such as a OneDrive folder that holds the evidence copy.
    """
    source, place = path.resolve(), root.resolve()
    profile = evidence_profile_folder(source, place)
    start = profile if profile is not None and place.is_relative_to(profile) else _client_folder(place) or place.parent
    return (source.relative_to(start) if source.is_relative_to(start) else source).as_posix().lower()


def is_cloud_sync_db_candidate(path: Path, root: Path) -> bool:
    if path.name.lower() in CLOUD_SYNC_DB_CLIENTS:
        return True
    if path.name.lower() not in CLOUD_SYNC_DB_NAMES and path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
        return False
    place = evidence_place(path, root)
    return any(term in place for term in CLOUD_SYNC_PATH_TERMS)


def infer_cloud_sync_provider(path: Path, root: Path) -> str:
    client = CLOUD_SYNC_DB_CLIENTS.get(path.name.lower())
    if client:
        return client
    lowered = evidence_place(path, root)
    if "onedrive" in lowered:
        return "onedrive"
    if "drivefs" in lowered or "google drive" in lowered or "googledrive" in lowered:
        return "google-drive"
    return "cloud-sync"


def cloud_sync_risk_flags(sync_provider: str, schema_inventory: Mapping[str, object]) -> list[str]:
    flags = [f"desktop-cloud-sync:{sync_provider}"]
    summary = schema_inventory.get("semantic_summary")
    lowered = json.dumps(summary, ensure_ascii=False, default=str).lower() if summary else ""
    if any(term in lowered for term in ("delete", "removed", "trash")):
        flags.append("possible-sync-delete-state")
    if any(term in lowered for term in ("share", "permission", "owner")):
        flags.append("possible-sharing-state")
    if schema_inventory.get("opened_readonly"):
        flags.append("sync-db-sqlite-opened")
    return flags


def sqlite_sync_schema_inventory(
    path: Path, *, database_copy: DatabaseCopy, max_tables: int = 30, max_columns: int = 80
) -> dict[str, object]:
    inventory: dict[str, object] = {
        "profile_version": "desktop-cloud-sync-schema-inventory-v1",
        "opened_readonly": False,
        "open_status": "not-sqlite-header",
        "table_count": 0,
        "total_row_count": 0,
        "tables": [],
        "values_redacted": True,
    }
    try:
        with path.open("rb") as handle:
            if handle.read(len(SQLITE_HEADER)) != SQLITE_HEADER:
                note_unknown_start(path)
                return inventory
    except OSError:
        inventory["open_status"] = "read-failed"
        return inventory
    try:
        with open_sqlite_snapshot(path, database_copy=database_copy) as connection:
            table_names = [
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name"
                ).fetchall()
            ][:max_tables]
            tables: list[dict[str, object]] = []
            total_rows = 0
            for table_name in table_names:
                columns = sorted(sqlite_table_columns(connection, table_name))[:max_columns]
                row_count = sqlite_row_count_safe(connection, table_name)
                if isinstance(row_count, int):
                    total_rows += row_count
                tables.append(
                    {
                        "name": table_name,
                        "columns": columns,
                        "row_count": row_count,
                        "semantic_hints": sync_table_semantic_hints(table_name, columns),
                    }
                )
            inventory.update(
                {
                    "opened_readonly": True,
                    "open_status": "opened",
                    "table_count": len(table_names),
                    "total_row_count": total_rows,
                    "tables": tables,
                    "semantic_summary": summarize_sync_tables(tables),
                }
            )
    except (sqlite3.Error, OSError) as exc:
        inventory["open_status"] = "sqlite-open-failed"
        inventory["sqlite_error"] = str(exc)[:240]
    return inventory


def sqlite_row_count_safe(connection: sqlite3.Connection, table_name: str) -> int | None:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", table_name):
        return None
    try:
        row = connection.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()
    except sqlite3.Error:
        return None
    return int(row[0]) if row else None


def sync_table_semantic_hints(table_name: str, columns: Sequence[str]) -> list[str]:
    lowered = " ".join([table_name, *columns]).lower()
    hints = []
    for hint, terms in {
        "file-metadata": ("file", "path", "name", "size", "hash"),
        "sync-state": ("sync", "dirty", "upload", "download", "status"),
        "delete-state": ("delete", "trash", "removed"),
        "sharing-state": ("share", "permission", "owner", "acl"),
        "account-state": ("account", "email", "user", "tenant"),
    }.items():
        if any(term in lowered for term in terms):
            hints.append(hint)
    return hints


def summarize_sync_tables(tables: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    counts: dict[str, int] = {}
    for table in tables:
        for hint in table.get("semantic_hints", []) if isinstance(table.get("semantic_hints"), list) else []:
            counts[str(hint)] = counts.get(str(hint), 0) + 1
    return [{"value": value, "count": count} for value, count in sorted(counts.items())]


def desktop_cloud_sync_row_relevant(semantic_hints: Sequence[str]) -> bool:
    return bool(set(semantic_hints).intersection({"file-metadata", "sync-state", "delete-state", "sharing-state"}))


def desktop_cloud_sync_selected_columns(columns: Sequence[str]) -> list[str]:
    wanted_terms = (
        "path",
        "file",
        "name",
        "resource",
        "remote",
        "drive",
        "id",
        "sync",
        "status",
        "state",
        "operation",
        "delete",
        "trash",
        "removed",
        "share",
        "permission",
        "owner",
        "email",
        "account",
        "user",
        "time",
        "date",
        "created",
        "modified",
        "updated",
    )
    selected: list[str] = []
    for column in columns:
        normalized = normalize_key(column)
        if any(term in normalized for term in wanted_terms):
            selected.append(column)
        if len(selected) >= 16:
            break
    return selected


def normalize_sync_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        decoded = value.decode("utf-8", errors="replace")
    else:
        decoded = str(value)
    return " ".join(decoded.split())[:500]


def first_sync_value(values: Mapping[str, str], names: Sequence[str]) -> str:
    normalized_to_value = {normalize_key(key): value for key, value in values.items() if value}
    for name in names:
        normalized = normalize_key(name)
        if normalized in normalized_to_value:
            return normalized_to_value[normalized]
    for name in names:
        normalized = normalize_key(name)
        for key, value in normalized_to_value.items():
            if normalized in key:
                return value
    return ""


def sync_timestamp_candidates(values: Mapping[str, str]) -> dict[str, str]:
    timestamps: dict[str, str] = {}
    for column, value in values.items():
        normalized = normalize_key(column)
        if value and any(term in normalized for term in ("time", "date", "created", "modified", "updated")):
            timestamps[column] = normalize_sync_timestamp(value)
    return timestamps


def normalize_sync_timestamp(value: str) -> str:
    """ISO time of a number by its magnitude; the raw text when it is no number or lies outside 1980 .. 2100."""
    stripped = value.strip()
    if not stripped:
        return ""
    if re.fullmatch(r"\d{9,18}", stripped):
        number = int(stripped)
        if number > 10_000_000_000_000_000:
            scale, unix = 1_000_000, number - WEBKIT_UNIX_OFFSET_SECONDS * 1_000_000
            iso = isoformat_from_webkit_micros(number)
        else:
            scale = 1_000_000 if number > 10_000_000_000_000 else 1000 if number > 10_000_000_000 else 1
            unix, iso = number, isoformat_from_timestamp(number / scale)
        earliest, latest = PLAUSIBLE_UNIX_SECONDS
        return iso if iso and earliest * scale <= unix <= latest * scale else stripped
    return stripped[:120]


def desktop_cloud_sync_row_profile(values: Mapping[str, str], semantic_hints: Sequence[str]) -> dict[str, object]:
    preview_text = json.dumps(values, ensure_ascii=False, sort_keys=True)
    return {
        "profile_version": "desktop-cloud-sync-row-review-profile-v1",
        "semantic_hints": list(semantic_hints),
        "has_path_candidate": bool(first_sync_value(values, ("local_path", "path", "file_path", "filename", "name"))),
        "has_account_candidate": bool(first_sync_value(values, ("owner_email", "email", "account", "owner", "user"))),
        "has_sync_status_candidate": bool(first_sync_value(values, ("sync_status", "status", "state", "operation"))),
        "has_deleted_state_candidate": bool(first_sync_value(values, ("deleted", "is_deleted", "trashed", "removed"))),
        "values_are_candidates": True,
        "row_hash": hashlib.sha256(preview_text.encode("utf-8", errors="replace")).hexdigest(),
        "source_viewer_hint": "Open the sync DB row and corroborate with MFT/USN/browser/cloud export before reporting leakage.",
        "not_proof_of": [
            "cloud-upload-completed",
            "file-deleted-from-cloud",
            "share-permission-effective-state",
            "account-scope-completeness",
        ],
        "report_blockers": [
            "provider-sync-schema-fixture-required",
            "cloud-provider-export-diff-required",
            "filesystem-timeline-corroboration-required",
        ],
    }


def cloud_sync_row_risk_flags(values: Mapping[str, str], semantic_hints: Sequence[str]) -> list[str]:
    lowered = json.dumps(values, ensure_ascii=False, default=str).lower()
    flags = ["desktop-cloud-sync-row-candidate"]
    flags.extend(f"sync-row:{hint}" for hint in semantic_hints)
    if any(term in lowered for term in ("upload", "uploaded", "cloudonly", "synced")):
        flags.append("possible-cloud-upload-or-sync-state")
    if any(term in lowered for term in ("delete", "deleted", "trash", "removed")):
        flags.append("possible-cloud-delete-state")
    if any(term in lowered for term in ("share", "permission", "acl", "owner")):
        flags.append("possible-cloud-sharing-state")
    if re.search(r"(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", lowered):
        flags.append("cloud-account-email-candidate")
    return browser_unique_preserve_order(flags)
