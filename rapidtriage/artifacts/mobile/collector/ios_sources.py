"""iOS backup manifest, plist metadata and keychain inventories."""

from __future__ import annotations

import plistlib
import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from ....core.submission import compute_hashes
from ..constants import MAX_IOS_BACKUP_FILES, MAX_SQLITE_TABLES
from ..helpers import (
    normalize_timestamp,
    sqlite_columns,
    sqlite_row_count,
    sqlite_table_names,
)
from ..ios import (
    PLIST_READ_ERRORS,
    build_ios_backup_root_profile,
    build_ios_backup_scope_profile,
    build_ios_keychain_authority_gate,
    build_ios_keychain_scope_profile,
    build_ios_keychain_table_profile,
    ios_app_database_candidates,
    ios_backup_root_file_profile,
    sanitize_ios_plist,
)
from ..normalize import normalize_ios_backup_file
from .records import build_record

MAX_KEYCHAIN_COLUMNS = 50


def collect_ios_backup_metadata(path: Path) -> Iterable[ArtifactRecord]:
    if path.name == "Manifest.db":
        yield from collect_ios_manifest_db(path)
        return
    yield collect_ios_plist_metadata(path)


def collect_ios_manifest_db(path: Path) -> Iterable[ArtifactRecord]:
    database_copy = DatabaseCopy()
    emitted = 0
    manifest_rows: list[dict[str, object]] = []
    validation = {
        "manifest_db_present": True,
        "opened_readonly": False,
        "files_table_present": False,
        "row_limit": MAX_IOS_BACKUP_FILES,
    }
    snapshot_provenance: dict[str, object] = {}
    try:
        # Private working copy: evidence is never opened in place (no -wal/-shm).
        with open_sqlite_snapshot(path, provenance=snapshot_provenance, database_copy=database_copy) as connection:
            validation["opened_readonly"] = True
            columns = sqlite_columns(connection, "Files")
            validation["files_table_present"] = bool(columns)
            if columns:
                selected = [name for name in ("fileID", "domain", "relativePath", "flags") if name in columns]
                if selected:
                    query = f"SELECT {', '.join(selected)} FROM Files LIMIT ?"
                    for index, row in enumerate(connection.execute(query, (MAX_IOS_BACKUP_FILES,))):
                        row_dict = {key: row[key] for key in selected}
                        manifest_rows.append(row_dict)
                        emitted += 1
                        yield build_record(
                            path,
                            artifact_type="ios-backup-file",
                            source_index=index,
                            source_hashes=database_copy.hashes,
                            source_format="ios-manifest-db",
                            source_tool="ios-backup",
                            details=normalize_ios_backup_file(row_dict, validation),
                        )
    except sqlite3.Error as error:
        validation["sqlite_error"] = str(error)[:240]
    source_hashes = database_copy.hashes or compute_hashes(path)
    root_profile = build_ios_backup_root_profile(path, manifest_rows, validation)
    scope_profile = build_ios_backup_scope_profile(manifest_rows, validation)
    app_databases = ios_app_database_candidates(manifest_rows)
    validation["backup_root_profile_emitted"] = True
    validation["info_plist_present"] = bool(root_profile["required_files"].get("Info.plist", {}).get("present"))
    validation["status_plist_present"] = bool(root_profile["required_files"].get("Status.plist", {}).get("present"))
    validation["required_backup_files_present"] = bool(root_profile.get("required_files_present"))
    yield build_record(
        path,
        artifact_type="ios-backup-source",
        source_index=0,
        source_hashes=source_hashes,
        source_format="ios-manifest-db",
        source_tool="ios-backup",
        details={
            "event_type": "ios-backup-source",
            "timestamp": "",
            "row_count": emitted,
            "sqlite_snapshot_provenance": snapshot_provenance,
            "ios_backup_scope_profile": scope_profile,
            "ios_backup_root_profile": root_profile,
            "app_domain_count": sum(1 for row in manifest_rows if str(row.get("domain") or "").startswith("AppDomain-")),
            "app_database_candidate_count": len(app_databases),
            "app_database_candidates": app_databases[:50],
            "validation_checks": validation,
            "risk_flags": ["ios-backup-inventory"],
            "reporting_guidance": "Use as an authorized backup inventory and pivot list, not as final app-artifact testimony.",
        },
    )


def collect_ios_plist_metadata(path: Path) -> ArtifactRecord:
    source_hashes = compute_hashes(path)
    metadata: dict[str, object] = {}
    validation = {"plist_present": True, "plist_parseable": False, "secret_values_redacted": True}
    try:
        payload = plistlib.loads(path.read_bytes())
        if isinstance(payload, Mapping):
            metadata = sanitize_ios_plist(payload)
            validation["plist_parseable"] = True
    except PLIST_READ_ERRORS:
        metadata = {}
    return build_record(
        path,
        artifact_type="ios-backup-metadata",
        source_index=0,
        source_hashes=source_hashes,
        source_format="ios-plist",
        source_tool="ios-backup",
        details={
            "event_type": "ios-backup-metadata",
            "timestamp": normalize_timestamp(metadata.get("last_backup_date", "")),
            "plist_name": path.name,
            "metadata": metadata,
            **(
                {"available_keys_truncated": True}
                if metadata and metadata["available_key_count"] > len(metadata["available_keys"])
                else {}
            ),
            "ios_backup_root_file_profile": ios_backup_root_file_profile(path),
            "validation_checks": validation,
            "legal_limitations": [
                "metadata lists selected fields of the plist only; available_keys names the keys of the file, up to 80 of them.",
            ],
            "risk_flags": ["ios-backup-metadata"],
            "reporting_guidance": "Review device identifiers and backup status against the acquisition worksheet before reporting.",
        },
    )


def collect_ios_keychain_inventory(path: Path) -> ArtifactRecord:
    database_copy = DatabaseCopy()
    table_summaries: list[dict[str, object]] = []
    table_names: list[str] = []
    validation: dict[str, object] = {
        "keychain_candidate": True,
        "opened_readonly": False,
        "secrets_extracted": False,
        "values_redacted": True,
    }
    snapshot_provenance: dict[str, object] = {}
    try:
        # Private working copy: evidence is never opened in place (no -wal/-shm).
        with open_sqlite_snapshot(path, provenance=snapshot_provenance, database_copy=database_copy) as connection:
            validation["opened_readonly"] = True
            table_names = sqlite_table_names(connection)
            for table_name in table_names[:MAX_SQLITE_TABLES]:
                all_columns = sqlite_columns(connection, table_name)
                columns = all_columns[:MAX_KEYCHAIN_COLUMNS]
                keychain_table_profile = build_ios_keychain_table_profile(table_name, columns)
                table_summaries.append(
                    {
                        "table": table_name,
                        "row_count": sqlite_row_count(connection, table_name),
                        "columns": columns,
                        **(
                            {"columns_truncated": True, "table_column_count": len(all_columns)}
                            if len(all_columns) > len(columns)
                            else {}
                        ),
                        "table_class": keychain_table_profile["table_class"],
                        "sensitive_columns": keychain_table_profile["sensitive_columns"],
                        "protected_value_column_count": keychain_table_profile["protected_value_column_count"],
                        "row_sample_policy": "redacted-schema-only-no-values-read",
                    }
                )
    except sqlite3.Error as error:
        validation["sqlite_error"] = str(error)[:240]
    source_hashes = database_copy.hashes or compute_hashes(path)
    keychain_scope_profile = build_ios_keychain_scope_profile(table_summaries, validation)
    keychain_authority_gate = build_ios_keychain_authority_gate(table_summaries, validation)
    return build_record(
        path,
        artifact_type="ios-keychain-inventory",
        source_index=0,
        source_hashes=source_hashes,
        source_format="ios-keychain-db",
        source_tool="ios-backup",
        details={
            "event_type": "ios-keychain-inventory",
            "timestamp": "",
            "sqlite_snapshot_provenance": snapshot_provenance,
            "table_summaries": table_summaries,
            **(
                {"tables_truncated": True, "database_table_count": len(table_names)}
                if len(table_names) > len(table_summaries)
                else {}
            ),
            "ios_keychain_scope_profile": keychain_scope_profile,
            "ios_keychain_authority_gate": keychain_authority_gate,
            "protected_data_class_handling": {
                "status": "redacted-inventory-only",
                "default_label": "protected-data-redacted",
                "class_values_revealed": False,
                "column_values_revealed": False,
                "class_semantics_status": "requires-specialized-keybag-validation",
            },
            "controlled_reveal_audit": {
                "required_before_reveal": True,
                "reveal_performed": False,
                "audit_event_recorded": "not-applicable-no-secret-reveal",
            },
            "validation_checks": validation,
            "legal_limitations": [
                f"At most {MAX_SQLITE_TABLES} tables and {MAX_KEYCHAIN_COLUMNS} columns of each table are listed.",
            ],
            "legal_warning": "Do not use this row to infer passwords, tokens, or secrets. It records table/column inventory only.",
            "risk_flags": ["ios-keychain-inventory", "sensitive-artifact-redacted"],
            "reporting_guidance": "Document authorization and preserve original keychain database hash; use dedicated validated tooling for protected-data conclusions.",
        },
    )
