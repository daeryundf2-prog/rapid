"""App-data package, category, layout, SQLite schema inventory and artifact families."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from ...core.sqlite_snapshot import open_sqlite_snapshot
from .._shared import (
    LINE_APP_NAME_RE,
    quote_sqlite_identifier,
    read_prefix,
    sqlite_table_names,
)
from .constants import MAX_ANDROID_SQLITE_COLUMNS, MAX_ANDROID_SQLITE_TABLES


def android_user_storage(path: Path) -> tuple[str, str, str]:
    """``(package, user number, "user" | "user_de")`` of a file below ``data/user/<n>/<package>`` or ``data/user_de/<n>/<package>``."""
    parts = path.parts
    for index in range(len(parts) - 4):
        storage = parts[index + 1].lower()
        if parts[index].lower() == "data" and storage in ("user", "user_de") and parts[index + 2].isdigit():
            if looks_like_android_package(parts[index + 3]):
                return parts[index + 3], parts[index + 2], storage
    return "", "", ""


def package_from_android_data_path(path: Path) -> str:
    package = android_user_storage(path)[0]
    if package:
        return package
    parts = path.parts
    lowered = [part.lower() for part in parts]
    for marker in (("android", "data"), ("android", "media"), ("data", "data")):
        for index in range(len(parts) - len(marker)):
            if tuple(lowered[index : index + len(marker)]) == marker:
                candidate_index = index + len(marker)
                if candidate_index < len(parts):
                    candidate = parts[candidate_index]
                    if looks_like_android_package(candidate):
                        return candidate
    return ""


def looks_like_android_package(value: str) -> bool:
    return "." in value and all(part and part.replace("_", "").isalnum() for part in value.split("."))


def build_android_app_data_profile(path: Path, package: str, category: str, *, relative: Path | None = None) -> dict[str, object]:
    relative = relative or path
    lowered = str(relative).lower()
    candidate_family = "other"
    if any(
        token in lowered for token in ("sms", "message", "chat", "conversation", "whatsapp", "kakao", "telegram")
    ) or LINE_APP_NAME_RE.search(lowered):
        candidate_family = "communication"
    elif any(token in lowered for token in ("browser", "history", "cookie", "webview", "cache")):
        candidate_family = "browser"
    elif any(token in lowered for token in ("media", "image", "video", "audio", "thumb")):
        candidate_family = "media"
    sqlite_header = read_prefix(path, 16) == b"SQLite format 3\x00"
    sqlite_inventory = build_android_sqlite_schema_inventory(path) if sqlite_header else {
        "profile_version": "android-sqlite-schema-inventory-v1",
        "opened_readonly": False,
        "table_count": 0,
        "total_row_count": 0,
        "tables": [],
        "values_redacted": True,
        "read_policy": "schema-and-counts-only",
    }
    artifact_family_matrix = build_android_artifact_family_matrix(relative, sqlite_inventory)
    return {
        "profile_version": "android-app-data-profile-v1",
        "package": package,
        "relative_path_hint": "/".join(relative.parts[-6:]),
        "data_category": category,
        "candidate_store_family": candidate_family,
        "sqlite_header_present": sqlite_header,
        "sqlite_schema_inventory": sqlite_inventory,
        "artifact_family_matrix": artifact_family_matrix,
        "source_layout_profile": build_android_source_layout_profile(relative, package),
        "payload_decode_status": "not-decoded",
        "secret_extraction_status": "not-performed",
        "deleted_record_recovery_status": "not-validated",
        "schema_validation_status": "known-answer-required",
        "reporting_status": "inventory-only-validation-required",
        "required_before_report": [
            "validate package/path attribution against Android acquisition or backup manifest",
            "decode only app-specific schemas with versioned known-answer fixtures",
            "compare table/row inventory against ALEAPP/vendor export for the same source",
            "preserve encrypted-store and deleted-record limitations if payload decoding is unavailable",
        ],
    }


def build_android_source_layout_profile(path: Path, package: str) -> dict[str, object]:
    parts = list(path.parts)
    lowered = [part.lower() for part in parts]
    layout = "unknown-export-layout"
    for marker, label in (
        (("android", "data"), "external-app-data"),
        (("android", "media"), "external-app-media"),
        (("data", "data"), "private-app-data"),
    ):
        for index in range(len(parts) - len(marker)):
            if tuple(lowered[index : index + len(marker)]) == marker:
                layout = label
                break
        if layout != "unknown-export-layout":
            break
    user_package, user_number, storage = android_user_storage(path)
    if user_package and layout == "unknown-export-layout":
        layout = "device-protected-app-data" if storage == "user_de" else "private-app-data"
    if "backup" in lowered or "apps" in lowered:
        layout = f"{layout}+backup-export-hint" if layout != "unknown-export-layout" else "backup-export-hint"
    return {
        "profile_version": "android-source-layout-v1",
        "layout": layout,
        "package": package,
        "android_user_number": user_number,
        "package_path_attribution_status": "path-derived-review-required",
        "relative_path_hint": "/".join(path.parts[-8:]),
        "requires_acquisition_manifest": True,
    }


def build_android_sqlite_schema_inventory(path: Path) -> dict[str, object]:
    tables: list[dict[str, object]] = []
    table_names: list[str] = []
    total_rows = 0
    opened = False
    error = ""
    provenance: dict[str, object] = {}
    try:
        # Evidence is never opened in place: the snapshot copies the database
        # (and WAL) into a private directory so no -wal/-shm sidecar can be
        # created next to the evidence file.
        with open_sqlite_snapshot(path, provenance=provenance) as connection:
            opened = True
            table_names = sqlite_table_names(connection)
            for table_name in table_names[:MAX_ANDROID_SQLITE_TABLES]:
                identifier = quote_sqlite_identifier(table_name)
                columns: list[str] = []
                count = None
                table_error = ""
                try:
                    info = connection.execute(f"PRAGMA table_info({identifier})").fetchall()
                    columns = [str(row[1]) for row in info[:MAX_ANDROID_SQLITE_COLUMNS]]
                    count = connection.execute(f"SELECT COUNT(*) FROM {identifier}").fetchone()[0]
                    total_rows += count
                except sqlite3.Error as exc:
                    table_error = str(exc)[:240]
                    error = error or f"{table_name}: {exc}"[:240]
                tables.append(
                    {
                        "table": table_name,
                        "row_count": count,
                        "columns": columns,
                        "artifact_family": android_table_artifact_family(table_name, columns),
                        **({"sqlite_error": table_error} if table_error else {}),
                    }
                )
    except sqlite3.Error as exc:
        error = str(exc)[:240]
    complete = opened and not error and not provenance.get("damaged_pages") and len(table_names) == len(tables)
    return {
        "profile_version": "android-sqlite-schema-inventory-v1",
        "opened_readonly": opened,
        "table_count": len(table_names),
        "tables_truncated": len(table_names) > len(tables),
        "total_row_count": total_rows if complete else None,
        "tables": tables,
        "values_redacted": True,
        "read_policy": "schema-and-counts-only",
        "sqlite_error": error,
        "sqlite_snapshot_provenance": provenance,
        "validation_status": "inventory-ready" if complete else "review-required",
    }


def build_android_artifact_family_matrix(path: Path, sqlite_inventory: dict[str, object]) -> dict[str, object]:
    haystack = " ".join(
        [
            str(path).lower(),
            *[
                f"{table.get('table', '')} {' '.join(str(column) for column in table.get('columns', []))}".lower()
                for table in sqlite_inventory.get("tables", [])
                if isinstance(table, dict)
            ],
        ]
    )
    families = {
        "sms": any(token in haystack for token in ("sms", "mms", "message", "thread")),
        "call_log": any(token in haystack for token in ("call", "calls", "calllog")),
        "contacts": any(token in haystack for token in ("contact", "contacts", "phonebook", "addr")),
        "browser": any(token in haystack for token in ("browser", "history", "cookie", "webview", "url")),
        "media": any(token in haystack for token in ("media", "image", "video", "audio", "thumbnail")),
        "app_database": bool(sqlite_inventory.get("opened_readonly")),
    }
    return {
        "profile_version": "android-artifact-family-matrix-v1",
        "families": families,
        "positive_families": [family for family, present in sorted(families.items()) if present],
        "classification_basis": "path-table-column-names-only",
        "values_redacted": True,
        "content_claim_status": "not-decoded",
    }


def android_table_artifact_family(table_name: str, columns: list[str]) -> str:
    haystack = f"{table_name} {' '.join(columns)}".lower()
    if any(token in haystack for token in ("sms", "mms", "message", "thread", "chat", "conversation")):
        return "message-or-chat"
    if any(token in haystack for token in ("call", "calllog")):
        return "call-log"
    if any(token in haystack for token in ("contact", "phone", "addressbook", "addr")):
        return "contacts"
    if any(token in haystack for token in ("browser", "history", "cookie", "url", "webview")):
        return "browser"
    if any(token in haystack for token in ("media", "image", "video", "audio", "thumbnail")):
        return "media"
    if any(token in haystack for token in ("account", "token", "password", "secret", "credential")):
        return "credential-or-account"
    return "other"


def android_app_data_category(path: Path) -> str:
    lowered = str(path).lower()
    if lowered.endswith((".db", ".sqlite", ".sqlite3")):
        return "database"
    if any(token in lowered for token in ("shared_prefs", ".xml", ".json", ".plist")):
        return "configuration"
    if any(part.casefold() in {"tmp", "caches"} or part.casefold().endswith("cache") for part in path.parts[:-1]):
        return "cache"
    if any(token in lowered for token in ("media", "image", "video", "audio", ".jpg", ".png", ".mp4", ".m4a")):
        return "media"
    return "file"


def android_app_data_risk_flags(path: Path, category: str) -> list[str]:
    lowered = str(path).lower()
    flags = ["android-app-data-export", f"android-app-data-{category}"]
    if any(token in lowered for token in ("shared_prefs", "account", "cookie", "token", "credential", "key")):
        flags.append("sensitive-store-candidate")
    if any(token in lowered for token in ("sms", "call", "contact", "message", "chat")):
        flags.append("communication-store-candidate")
    if any(token in lowered for token in ("browser", "history", "url", "chrome", "firefox", "safari")):
        flags.append("browser-store-candidate")
    if any(token in lowered for token in ("media", "image", "video", "audio", "attachment")):
        flags.append("media-store-candidate")
    if category == "database":
        flags.append("structured-data-file")
    return flags
