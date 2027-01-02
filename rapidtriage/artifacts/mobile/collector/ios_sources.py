"""iOS backup manifest, plist metadata and keychain inventories."""

from __future__ import annotations

import plistlib
import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from ....core.submission import compute_hashes
from ..._coverage import truncated_source_record
from ..constants import MAX_IOS_BACKUP_FILES, MAX_SQLITE_TABLES
from ..helpers import (
    normalize_timestamp,
    sqlite_columns,
    sqlite_row_count,
    sqlite_table_names,
)
from ..ios import (
    PLIST_READ_ERRORS,
    build_ios_backup_deep_parser_manifest,
    build_ios_backup_report_grade_validation_plan,
    build_ios_backup_root_profile,
    build_ios_backup_scope_profile,
    build_ios_keychain_authority_gate,
    build_ios_keychain_deep_inventory_manifest,
    build_ios_keychain_report_grade_validation_plan,
    build_ios_keychain_scope_profile,
    build_ios_keychain_table_profile,
    ios_backup_root_file_profile,
    sanitize_ios_plist,
)
from ..normalize import normalize_ios_backup_file
from .records import PROVIDER_NAME, build_record


def collect_ios_backup_metadata(path: Path) -> Iterable[ArtifactRecord]:
    if path.name.lower() == "manifest.db":
        yield from collect_ios_manifest_db(path)
        return
    yield collect_ios_plist_metadata(path)


def collect_ios_manifest_db(path: Path) -> Iterable[ArtifactRecord]:
    database_copy = DatabaseCopy()
    manifest_rows: list[dict[str, object]] = []
    validation: dict[str, object] = {
        "manifest_db_present": True,
        "opened_readonly": False,
        "files_table_present": False,
        "file_mapping_columns_present": False,
        "row_limit": MAX_IOS_BACKUP_FILES,
    }
    snapshot_provenance: dict[str, object] = {}
    try:
        # Private working copy: evidence is never opened in place (no -wal/-shm).
        with open_sqlite_snapshot(path, provenance=snapshot_provenance, database_copy=database_copy) as connection:
            validation["opened_readonly"] = True
            errors: list[sqlite3.Error] = []
            columns = {name.lower() for name in sqlite_columns(connection, "Files", errors=errors) if name.isascii()}
            if errors:
                raise errors[0]
            validation["files_table_present"] = bool(columns)
            validation["file_mapping_columns_present"] = {"fileid", "domain", "relativepath"}.issubset(columns)
            if columns:
                selected = [name for name in ("fileID", "domain", "relativePath", "flags") if name.lower() in columns]
                if selected:
                    fields = ", ".join(f"{name} AS {name}" for name in selected)
                    query = f"SELECT {fields} FROM Files LIMIT ?"
                    for index, row in enumerate(connection.execute(query, (MAX_IOS_BACKUP_FILES + 1,))):
                        if index == MAX_IOS_BACKUP_FILES:
                            validation["truncated_by_row_limit"] = True
                            yield truncated_source_record(
                                PROVIDER_NAME,
                                path,
                                f"{path.name} 파일 목록은 상한인 {index:,}행까지만 읽었습니다. 이후 항목은 원본에서 확인하세요.",
                                rows_read=index,
                                rows_total=sqlite_row_count(connection, "Files"),
                            )
                            break
                        row_dict = {key: row[key] for key in selected}
                        manifest_rows.append(row_dict)
                        yield build_record(
                            path,
                            artifact_type="ios-backup-file",
                            source_index=index,
                            source_hashes=database_copy.hashes,
                            source_format="ios-manifest-db",
                            source_tool="ios-backup",
                            details={**normalize_ios_backup_file(row_dict, validation), **database_copy.citation()},
                        )
    except sqlite3.Error as error:
        validation["sqlite_error"] = str(error)[:240]
    if snapshot_provenance.get("damaged_pages"):
        validation["damaged_pages"] = True
    problem = validation.get("sqlite_error")
    if not problem and not validation["file_mapping_columns_present"]:
        problem = "Manifest.db: Files table or required mapping columns missing"
    if not problem and validation.get("damaged_pages"):
        problem = "Manifest.db: damaged pages"
    source_hashes = database_copy.hashes or compute_hashes(path)
    root_profile = build_ios_backup_root_profile(path, manifest_rows, validation)
    scope_profile = build_ios_backup_scope_profile(manifest_rows, validation)
    deep_parser_manifest = build_ios_backup_deep_parser_manifest(
        manifest_path=path,
        source_hashes=source_hashes,
        manifest_rows=manifest_rows,
        validation=validation,
        scope_profile=scope_profile,
        root_profile=root_profile,
    )
    validation["backup_root_profile_emitted"] = True
    validation["info_plist_present"] = bool(root_profile["required_files"].get("Info.plist", {}).get("present"))
    validation["status_plist_present"] = bool(root_profile["required_files"].get("Status.plist", {}).get("present"))
    validation["required_backup_files_present"] = bool(root_profile.get("required_files_present"))
    validation["ios_backup_deep_parser_manifest_emitted"] = True
    report_grade_validation_plan = build_ios_backup_report_grade_validation_plan(
        manifest_path=path,
        source_hashes=source_hashes,
        manifest_rows=manifest_rows,
        validation=validation,
        scope_profile=scope_profile,
        root_profile=root_profile,
        deep_parser_manifest=deep_parser_manifest,
    )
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
            "row_count": len(manifest_rows),
            **({
                "parser_error": True,
                "collection_status": "unreadable-partial",
                "coverage_status": "partial",
                "reason": problem,
                "reason_ko": "Manifest.db 파일 목록의 일부 또는 전체를 읽지 못했습니다.",
            } if problem else {}),
            "sqlite_snapshot_provenance": snapshot_provenance,
            **database_copy.citation(),
            "ios_backup_scope_profile": scope_profile,
            "ios_backup_root_profile": root_profile,
            "ios_backup_deep_parser_manifest": deep_parser_manifest,
            "ios_backup_deep_parser_manifest_hash": deep_parser_manifest["manifest_sha256"],
            "ios_backup_report_grade_validation_plan": report_grade_validation_plan,
            "ios_backup_report_grade_validation_plan_hash": report_grade_validation_plan["manifest_sha256"],
            "validation_checks": validation,
            "commercial_grade_blockers": [
                "Requires known-answer validation across encrypted/unencrypted backup variants.",
                "Does not decrypt protected files or parse application databases in-place.",
                "Must be correlated with acquisition logs and original backup hash manifests.",
            ],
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
            "ios_backup_root_file_profile": ios_backup_root_file_profile(path),
            "validation_checks": validation,
            "commercial_grade_blockers": [
                "Selected plist fields only; full backup/application semantic decoding is not implemented.",
                "Requires independent validation against known iOS backup fixtures before testimony.",
            ],
            "risk_flags": ["ios-backup-metadata"],
            "reporting_guidance": "Review device identifiers and backup status against the acquisition worksheet before reporting.",
        },
    )


def collect_ios_keychain_inventory(path: Path) -> ArtifactRecord:
    database_copy = DatabaseCopy()
    table_summaries: list[dict[str, object]] = []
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
            for table_name in sqlite_table_names(connection)[:MAX_SQLITE_TABLES]:
                columns = sqlite_columns(connection, table_name)[:50]
                keychain_table_profile = build_ios_keychain_table_profile(table_name, columns)
                table_summaries.append(
                    {
                        "table": table_name,
                        "row_count": sqlite_row_count(connection, table_name),
                        "columns": columns,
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
    keychain_deep_manifest = build_ios_keychain_deep_inventory_manifest(
        source_path=path,
        source_hashes=source_hashes,
        table_summaries=table_summaries,
        validation=validation,
        scope_profile=keychain_scope_profile,
        authority_gate=keychain_authority_gate,
    )
    keychain_report_grade_validation_plan = build_ios_keychain_report_grade_validation_plan(
        source_path=path,
        source_hashes=source_hashes,
        table_summaries=table_summaries,
        validation=validation,
        scope_profile=keychain_scope_profile,
        authority_gate=keychain_authority_gate,
        deep_inventory_manifest=keychain_deep_manifest,
    )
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
            "ios_keychain_scope_profile": keychain_scope_profile,
            "ios_keychain_authority_gate": keychain_authority_gate,
            "ios_keychain_deep_inventory_manifest": keychain_deep_manifest,
            "ios_keychain_deep_inventory_manifest_hash": keychain_deep_manifest["manifest_sha256"],
            "ios_keychain_report_grade_validation_plan": keychain_report_grade_validation_plan,
            "ios_keychain_report_grade_validation_plan_hash": keychain_report_grade_validation_plan[
                "manifest_sha256"
            ],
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
            "commercial_grade_blockers": [
                "Inventory only: RapidTriage does not decrypt or expose keychain secret values.",
                "Requires explicit legal authority and specialized validation before any protected-data analysis.",
            ],
            "legal_warning": "Do not use this row to infer passwords, tokens, or secrets. It records table/column inventory only.",
            "risk_flags": ["ios-keychain-inventory", "sensitive-artifact-redacted"],
            "reporting_guidance": "Document authorization and preserve original keychain database hash; use dedicated validated tooling for protected-data conclusions.",
        },
    )
