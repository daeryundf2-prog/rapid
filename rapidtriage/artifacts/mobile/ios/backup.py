"""iOS backup scope, root and file profiles, manifests and validation plan."""

from __future__ import annotations

import datetime as dt
import plistlib
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.independent_reference import not_validated
from ....core.link_safe_walk import info_is_link
from ....core.report_grade import as_mapping
from ..._shared import PLIST_READ_ERRORS, optional_text, plist_date_text, plist_text
from ..constants import (
    FUNCTIONAL_EXPANSION_BATCH_ID,
    IOS_BACKUP_REPORT_GRADE_BLOCKERS,
    IOS_BACKUP_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    IOS_QC_PREP_CONTRACT,
    IOS_QC_PREP_GOAL,
    IOS_QC_PREP_ITEM_NUMBER,
    MAX_IOS_BACKUP_FILES,
    MAX_SQLITE_TABLES,
    PARSER_VERSION,
)
from ..helpers import (
    _mobile_vendor_export_validation_command,
    compute_file_sha256,
    ios_backup_file_risk_flags,
    is_message_store_name,
    normalize_timestamp,
    sha256_text,
    source_record_id,
)
from ..validation_plans import (
    VALIDATION_OUTPUT_ROOT,
    VALIDATION_OUTPUT_STEP,
    report_slot_ids,
    seal_manifest,
)


def build_ios_backup_scope_profile(
    rows: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
) -> dict[str, object]:
    domain_counts: dict[str, int] = {}
    risk_counts: dict[str, int] = {}
    for row in rows:
        domain = optional_text(row.get("domain"))
        relative_path = optional_text(row.get("relativePath"))
        if domain:
            domain_counts[domain] = domain_counts.get(domain, 0) + 1
        for flag in ios_backup_file_risk_flags(domain, relative_path):
            risk_counts[flag] = risk_counts.get(flag, 0) + 1
    return {
        "profile_version": "ios-backup-scope-v1",
        "manifest_row_count": len(rows),
        "row_limit": validation.get("row_limit", MAX_IOS_BACKUP_FILES),
        "truncated_by_row_limit": bool(validation.get("truncated_by_row_limit")),
        "domain_count": len(domain_counts),
        "top_domains": [
            {"domain": domain, "file_count": count}
            for domain, count in sorted(domain_counts.items(), key=lambda item: (-item[1], item[0]))[:25]
        ],
        "risk_counts": dict(sorted(risk_counts.items())),
        "protected_payload_decode": "not-performed",
        "encrypted_backup_unlock": "not-performed",
        "reporting_status": "manifest-inventory-validation-required",
    }


def _mapping_complete(validation: Mapping[str, object]) -> bool:
    return bool(
        validation.get("opened_readonly") and validation.get("file_mapping_columns_present")
        and not validation.get("sqlite_error") and not validation.get("damaged_pages")
        and not validation.get("truncated_by_row_limit")
    )


def build_ios_backup_root_profile(
    manifest_path: Path,
    rows: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
) -> dict[str, object]:
    backup_root = manifest_path.parent
    companions = _backup_companions(backup_root)
    info_profile, info_metadata = companions["Info.plist"]
    status_profile, status_metadata = companions["Status.plist"]
    root_files = {
        "Manifest.db": ios_backup_root_file_profile(manifest_path),
        "Info.plist": info_profile,
        "Status.plist": status_profile,
    }
    keychain_profile, _ = companions["keychain-2.db"]
    # WHY: An unreadable Manifest.plist leaves the encryption state of the backup evidence unknown.
    manifest_profile, manifest_metadata = companions["Manifest.plist"]
    encrypted_hint = manifest_profile.get("read_error") or manifest_profile.get("metadata_error") or any(
        metadata[key] is not False
        for metadata in (manifest_metadata, info_metadata, status_metadata)
        for key in ("is_encrypted", "encrypted") if key in metadata
    )
    domain_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for row in rows:
        domain = optional_text(row.get("domain"))
        relative_path = optional_text(row.get("relativePath"))
        if domain:
            domain_counts[domain] = domain_counts.get(domain, 0) + 1
        category = build_ios_backup_file_profile(domain, relative_path, optional_text(row.get("fileID")), row.get("flags"))["category"]
        category_counts[category] = category_counts.get(category, 0) + 1
    missing_required = [name for name, profile in root_files.items() if profile.get("present") is False]
    return {
        "profile_version": "ios-backup-root-profile-v1",
        "backup_root": str(backup_root.resolve()),
        "required_files": root_files,
        "keychain_file": keychain_profile,
        **({"manifest_plist": manifest_profile} if manifest_profile.get("present") or manifest_profile.get("read_error") else {}),
        "required_files_present": all(profile.get("present") for profile in root_files.values()),
        "missing_required_files": missing_required,
        "manifest_opened_readonly": bool(validation.get("opened_readonly")),
        "files_table_present": bool(validation.get("files_table_present")),
        "manifest_row_count": len(rows),
        "domain_count": len(domain_counts),
        "top_domains": [
            {"domain": domain, "file_count": count}
            for domain, count in sorted(domain_counts.items(), key=lambda item: (-item[1], item[0]))[:25]
        ],
        "category_counts": dict(sorted(category_counts.items())),
        "device_name": optional_text(info_metadata.get("device_name")),
        "product_version": optional_text(info_metadata.get("product_version")),
        "last_backup_date": normalize_timestamp(info_metadata.get("last_backup_date", "")),
        "snapshot_state": optional_text(status_metadata.get("snapshot_state")),
        "is_full_backup": status_metadata.get("is_full_backup"),
        "encrypted_backup_state": "encrypted-or-unknown" if encrypted_hint else "not-indicated",
        "encrypted_backup_unlock": "authority-required-if-encrypted",
        "validation_status": "inventory-ready"
        if all(file.get("sha256") and not file.get("metadata_error") for file in root_files.values())
        and _mapping_complete(validation)
        else "review-required",
        "reporting_status": "backup-root-inventory-not-content-decode",
    }


def build_ios_backup_deep_parser_manifest(
    *,
    manifest_path: Path,
    source_hashes: Mapping[str, str],
    manifest_rows: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
    scope_profile: Mapping[str, object],
    root_profile: Mapping[str, object],
) -> dict[str, object]:
    backup_root = manifest_path.parent
    candidate_rows: list[dict[str, object]] = []
    category_counts: dict[str, int] = {}
    app_domain_count = 0
    for index, row in enumerate(manifest_rows):
        domain = optional_text(row.get("domain"))
        relative_path = optional_text(row.get("relativePath"))
        file_id = optional_text(row.get("fileID"))
        file_profile = build_ios_backup_file_profile(domain, relative_path, file_id, row.get("flags"))
        category = optional_text(file_profile.get("category")) or "other"
        category_counts[category] = category_counts.get(category, 0) + 1
        if domain.startswith("AppDomain-"):
            app_domain_count += 1
        lowered_path = relative_path.lower()
        suffix = Path(relative_path).suffix.lower()
        is_app_db_candidate = (
            suffix in {".db", ".sqlite", ".sqlite3"}
            or category in {"message-or-chat-store", "credential-or-account-candidate"}
            or any(token in lowered_path for token in ("sms", "chat", "message", "browser", "history", "contacts"))
        )
        if is_app_db_candidate:
            candidate_rows.append(
                {
                    "source_index": index,
                    "file_id_sha256": sha256_text(file_id) if file_id else "",
                    "domain": domain,
                    "relative_path": relative_path,
                    "logical_path": f"{domain}/{relative_path}".strip("/"),
                    "category": category,
                    "payload_decode_status": "not-decoded",
                    "schema_validation_status": "candidate-needs-app-version-fixture",
                }
            )
    manifest: dict[str, object] = {
        "manifest_version": "ios-backup-deep-parser-manifest-v1",
        "item_number": 27,
        "gap_id": "#27",
        "artifact_goal": "iOS backup Manifest.db, plist metadata, app database candidates, and encrypted/protected-data gates",
        "parser_version": PARSER_VERSION,
        "source_path": str(manifest_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "backup_root": str(backup_root.resolve()),
        "source_viewer_locator": {
            "viewer": "ios-backup-deep-parser-source",
            "source_path": str(manifest_path.resolve()),
            "artifact_type": "ios-backup-source",
        },
        "manifest_db": {
            "opened_readonly": bool(validation.get("opened_readonly")),
            "files_table_present": bool(validation.get("files_table_present")),
            "manifest_row_count": len(manifest_rows),
            "row_limit": scope_profile["row_limit"],
            "truncated_by_row_limit": scope_profile["truncated_by_row_limit"],
        },
        "root_integrity": {
            "required_files_present": bool(root_profile.get("required_files_present")),
            "missing_required_files": list(root_profile.get("missing_required_files") or []),
            "required_files": root_profile.get("required_files", {}),
            "keychain_file": root_profile.get("keychain_file", {}),
        },
        "device_metadata": {
            "device_name": optional_text(root_profile.get("device_name")),
            "product_version": optional_text(root_profile.get("product_version")),
            "last_backup_date": optional_text(root_profile.get("last_backup_date")),
            "snapshot_state": optional_text(root_profile.get("snapshot_state")),
            "is_full_backup": root_profile.get("is_full_backup"),
            "encrypted_backup_state": optional_text(root_profile.get("encrypted_backup_state")),
        },
        "domain_and_category_summary": {
            "domain_count": scope_profile.get("domain_count"),
            "top_domains": scope_profile.get("top_domains", []),
            "category_counts": dict(sorted(category_counts.items())),
            "risk_counts": scope_profile.get("risk_counts", {}),
            "app_domain_count": app_domain_count,
        },
        "app_database_candidates": {
            "candidate_count": len(candidate_rows),
            "candidate_sample": candidate_rows[:50],
            "message_store_candidate_count": category_counts.get("message-or-chat-store", 0),
            "credential_or_account_candidate_count": category_counts.get("credential-or-account-candidate", 0),
        },
        "capability_statement": {
            "manifest_db_domain_file_mapping": True,
            "info_status_plist_inventory": True,
            "app_database_candidate_detection": True,
            "file_payload_decode": False,
            "encrypted_backup_unlock": False,
            "deleted_record_recovery": False,
            "protected_data_class_decode": False,
        },
        "validation": {
            "implemented": True,
            "usable": True,
            **not_validated(),
            "manifest_opened_readonly": bool(validation.get("opened_readonly")),
            "required_backup_files_present": bool(root_profile.get("required_files_present")),
            "encrypted_backup_authority_attached": False,
            "trusted_ios_backup_diff_attached": False,
            "app_db_schema_known_answer_attached": False,
            "commercial_grade": False,
        },
        "commercial_blockers": [
            "encrypted-backup-unlock-workflow-evidence-required",
            "application-database-schema-known-answer-required",
            "deleted-record-semantics-known-answer-required",
            "trusted-ios-backup-parser-diff-required",
        ],
        "reporting_status": "ios-backup-deep-parser-inventory-not-content-decode",
    }
    return seal_manifest(manifest)


def build_ios_backup_report_grade_validation_plan(
    *,
    manifest_path: Path,
    source_hashes: Mapping[str, str],
    manifest_rows: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
    scope_profile: Mapping[str, object],
    root_profile: Mapping[str, object],
    deep_parser_manifest: Mapping[str, object],
) -> dict[str, object]:
    backup_root = manifest_path.parent
    output_root = VALIDATION_OUTPUT_ROOT
    encrypted_state = optional_text(root_profile.get("encrypted_backup_state"))
    encrypted_or_unknown = encrypted_state not in {"", "not-indicated"}
    required_files = as_mapping(root_profile.get("required_files"))
    keychain_file = as_mapping(root_profile.get("keychain_file"))
    manifest_row_count = int(scope_profile.get("manifest_row_count") or len(manifest_rows))
    app_candidates = as_mapping(deep_parser_manifest.get("app_database_candidates"))
    validation_commands = [
        _mobile_vendor_export_validation_command(
            "source-backup-manifest",
            ["rapidtriage", "manifest", str(backup_root), "--output", str(output_root / "source-backup-manifest.json")],
            purpose="Hash the authorized iOS backup root and preserve Manifest.db/plist/keychain source inventory.",
            expected_output=str(output_root / "source-backup-manifest.json"),
            status="work-directory-required",
        ),
        _mobile_vendor_export_validation_command(
            "ios-backup-import",
            [
                "rapidtriage",
                "artifacts",
                str(backup_root),
                "--kind",
                "mobile-export",
                "--output",
                str(output_root / "rapidtriage-ios-backup.json"),
            ],
            purpose="Regenerate RapidTriage iOS backup Manifest.db, plist, and keychain inventory rows.",
            expected_output=str(output_root / "rapidtriage-ios-backup.json"),
            status="work-directory-required",
        ),
        _mobile_vendor_export_validation_command(
            "encrypted-backup-authority-review",
            [
                "<analyst>",
                "attach-encrypted-backup-authority-and-unlock-log",
                str(backup_root),
            ],
            purpose="Attach lawful authority and unlock transcript only if the backup is encrypted or protected payloads are decoded.",
            expected_output=str(output_root / "encrypted-backup-authority-review.json"),
            trusted_tool=True,
            status="complete" if not encrypted_or_unknown else "authority-required",
        ),
        _mobile_vendor_export_validation_command(
            "trusted-ios-backup-parser-diff",
            [
                "rapidtriage",
                "cross-tool-validate",
                "--rapid-output",
                str(output_root / "rapidtriage-ios-backup.json"),
                "--reference-output",
                "ileapp=<iLEAPP-ios-backup.csv-or-json>",
                "--reference-output",
                "cellebrite=<Cellebrite-ios-backup.csv-or-json>",
                "--backlog-item",
                "27",
                "--source-evidence",
                str(manifest_path),
                "--tool-version",
                "ileapp=<version>",
                "--tool-command",
                "ileapp=<command>",
                "--corpus-scope",
                "<ios-version-encrypted-unencrypted-deleted-record-known-answer-scope>",
                "--output",
                str(output_root / "ios-backup-trusted-diff.json"),
                "--json",
            ],
            purpose="Compare Manifest.db file/domain/path rows and app database candidates against trusted iOS parsers.",
            expected_output=str(output_root / "ios-backup-trusted-diff.json"),
            trusted_tool=True,
            status="pending-cross-tool-validate",
        ),
    ]
    evidence_slots = [
        {
            "id": "manifest-db-source-integrity",
            "label": "Manifest.db SHA-256 and read-only source identity",
            "status": "complete" if source_hashes.get("sha256") else "pending-source-hash",
            "required_before_report": True,
            "sha256": source_hashes.get("sha256", ""),
        },
        {
            "id": "manifest-files-table-readonly-open",
            "label": "Manifest.db Files table opened read-only",
            "status": "complete"
            if _mapping_complete(validation)
            else "review-required",
            "required_before_report": True,
            "manifest_row_count": manifest_row_count,
            "row_limit": scope_profile["row_limit"],
            "truncated_by_row_limit": bool(scope_profile.get("truncated_by_row_limit")),
        },
        {
            "id": "backup-root-required-files",
            "label": "Manifest.db, Info.plist, and Status.plist presence and hashes",
            "status": "missing-required-files" if root_profile.get("missing_required_files")
            else "review-required" if any(as_mapping(file).get("read_error") for file in required_files.values())
            else "complete",
            "required_before_report": True,
            "required_files": dict(required_files),
            "missing_required_files": list(root_profile.get("missing_required_files") or []),
        },
        {
            "id": "plist-device-status-metadata",
            "label": "Info/Status plist device and backup status metadata",
            "status": "complete"
            if validation.get("info_plist_present") and validation.get("status_plist_present")
            and not any(
                as_mapping(required_files.get(name)).get(key)
                for name in ("Info.plist", "Status.plist") for key in ("read_error", "metadata_error")
            )
            else "review-required",
            "required_before_report": True,
            "device_name": optional_text(root_profile.get("device_name")),
            "product_version": optional_text(root_profile.get("product_version")),
            "snapshot_state": optional_text(root_profile.get("snapshot_state")),
            "is_full_backup": root_profile.get("is_full_backup"),
        },
        {
            "id": "keychain-linkage-inventory",
            "label": "keychain-2.db presence recorded without secret reveal",
            "status": "review-required" if keychain_file.get("read_error")
            else "complete" if keychain_file.get("present") else "not-present-or-not-exported",
            "required_before_report": False,
            "keychain_file": dict(keychain_file),
            "secret_values_revealed": False,
        },
        {
            "id": "app-database-candidate-map",
            "label": "App database/message/media candidate map from Manifest.db",
            "status": "review-required" if not _mapping_complete(validation)
            else "complete" if deep_parser_manifest.get("manifest_sha256") else "pending-deep-parser-manifest",
            "required_before_report": True,
            "deep_parser_manifest_sha256": optional_text(deep_parser_manifest.get("manifest_sha256")),
            "candidate_count": int(app_candidates.get("candidate_count") or 0),
            "message_store_candidate_count": int(app_candidates.get("message_store_candidate_count") or 0),
        },
        {
            "id": "encrypted-backup-authority",
            "label": "Encrypted/protected backup lawful authority and unlock transcript",
            "status": "complete" if not encrypted_or_unknown else "authority-required",
            "required_before_report": encrypted_or_unknown,
            "encrypted_backup_state": encrypted_state or "not-indicated",
            "protected_payload_decode_performed": False,
        },
        {
            "id": "trusted-ios-backup-parser-diff",
            "label": "Trusted iLEAPP/Cellebrite/AXIOM Manifest.db row diff",
            "status": "pending-cross-tool-validate",
            "required_before_report": True,
            "required_fields": [
                "file_id",
                "domain",
                "relative_path",
                "logical_path",
                "protection_class",
                "file_size",
                "app_database_candidate",
            ],
        },
        {
            "id": "app-database-schema-known-answer",
            "label": "SMS/media/app DB schema known-answer corpus",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["sms.db", "Photos/media", "Safari/browser", "third-party AppDomain database"],
        },
        {
            "id": "deleted-record-semantics-corpus",
            "label": "Deleted/edited row and protected-data class known-answer corpus",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["live row", "deleted row", "WAL/SHM residue", "protected class boundary"],
        },
        {
            "id": "independent-ios-backup-review",
            "label": "Independent review of backup acquisition, unlock, and parser diff procedure",
            "status": "external-review-required",
            "required_before_commercial_grade": True,
            "required_materials": ["backup acquisition log", "Manifest.db hash", "trusted diff", "authority record if encrypted"],
        },
    ]
    ready_slots, blocker_slots = report_slot_ids(evidence_slots)
    payload: dict[str, object] = {
        "profile_version": IOS_BACKUP_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 27,
        "gap_id": "#27",
        "source_path": str(manifest_path.resolve()),
        "backup_root": str(backup_root.resolve()),
        "source_hashes": dict(source_hashes),
        "status": "report-validation-blocked" if blocker_slots else "ready-for-report-review",
        "commercial_grade_ready": False,
        "scope_profile": dict(scope_profile),
        "root_profile": dict(root_profile),
        "ios_backup_deep_parser_manifest_hash": optional_text(deep_parser_manifest.get("manifest_sha256")),
        "validation_commands": validation_commands,
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slots,
        "blocking_slot_ids": blocker_slots,
        "report_claim_boundary": (
            "This plan can make Manifest.db/plist inventory reviewable when report-required slots pass; "
            "it is not proof of decrypted protected file content, app database semantics, deleted-record recovery, "
            "or complete device acquisition without trusted parser diffs and authority evidence."
        ),
        "commercial_grade_blockers": list(IOS_BACKUP_REPORT_GRADE_BLOCKERS),
        "operator_next_steps": [
            VALIDATION_OUTPUT_STEP,
            "Preserve the original iOS backup folder and hash Manifest.db before import.",
            "Regenerate RapidTriage iOS backup rows from the backup root.",
            "Run trusted iLEAPP/Cellebrite/AXIOM diff for Manifest.db file/domain/path rows.",
            "Attach encrypted-backup authority and unlock logs only when protected payload decoding is performed.",
            "Attach app DB/deleted-record known-answer fixtures before commercial-grade wording.",
        ],
    }
    return seal_manifest(payload)


def _backup_companions(root: Path) -> dict[str, tuple[dict[str, object], dict[str, object]]]:
    """Use the spelling on disk. Never pick a device or encryption flag by directory order."""
    names = ("Info.plist", "Status.plist", "Manifest.plist", "keychain-2.db")
    matches: dict[str, list[Path]] = {name.lower(): [] for name in names}
    for entry in root.glob("*"):
        candidates = matches.get(entry.name.lower())
        if candidates is not None:
            candidates.append(entry)

    result = {}
    for name in names:
        paths = matches[name.lower()]
        metadata: dict[str, object] = {}
        if len(paths) > 1:
            profile = {"name": name, "present": True, "read_error": "ambiguous-name",
                       "candidate_paths": sorted(map(str, paths))}
        else:
            path = paths[0] if paths else root / name
            profile = ios_backup_root_file_profile(path)
            if name.endswith(".plist") and profile.get("sha256"):
                metadata, problem = _read_ios_plist(path)
                if problem:
                    profile["metadata_error"] = problem
        result[name] = profile, metadata
    return result


def ios_backup_root_file_profile(path: Path) -> dict[str, object]:
    profile: dict[str, object] = {"path": str(path.absolute()), "name": path.name, "present": False}
    try:
        info = path.lstat()
    except FileNotFoundError:
        return profile
    except OSError as error:
        profile.update(present=None, read_error=str(error))
        return profile
    if info_is_link(info) or not stat.S_ISREG(info.st_mode):
        profile["read_error"] = "not-a-regular-file"
        return profile
    profile.update(present=True, size=info.st_size)
    try:
        profile["sha256"] = compute_file_sha256(path)
    except OSError as error:
        profile["read_error"] = str(error)
    return profile


def _read_ios_plist(path: Path) -> tuple[dict[str, object], str]:
    """Return selected fields and any problem reading the plist."""
    try:
        payload = plistlib.loads(path.read_bytes())
    except PLIST_READ_ERRORS as error:
        return {}, f"{type(error).__name__}: {error}"
    if not isinstance(payload, Mapping):
        return {}, "not-a-dictionary"
    return sanitize_ios_plist(payload), ""


def build_ios_backup_file_profile(
    domain: str,
    relative_path: str,
    file_id: str,
    flags: object,
) -> dict[str, object]:
    lowered = f"{domain}/{relative_path}".lower()
    category = "other"
    if is_message_store_name(lowered):
        category = "message-or-chat-store"
    elif any(token in lowered for token in ("photo", "camera", "dcim", ".jpg", ".mov", ".mp4")):
        category = "media"
    elif any(token in lowered for token in ("cookie", "account", "credential", "keychain")):
        category = "credential-or-account-candidate"
    return {
        "profile_version": "ios-backup-file-v1",
        "domain": domain,
        "relative_path": relative_path,
        "file_id_present": bool(file_id),
        "category": category,
        "flags_raw": optional_text(flags),
        "payload_decode_status": "not-decoded",
        "deleted_record_recovery_status": "not-validated",
        "required_before_report": [
            "validate fileID/domain/path mapping against a trusted iOS backup parser",
            "decode the target app database with schema-version fixtures before content conclusions",
            "attach encrypted-backup unlock authority and logs if protected data is required",
        ],
    }


def sanitize_ios_plist(payload: Mapping[str, object]) -> dict[str, object]:
    allowed = {
        "Build Version": "build_version",
        "Device Name": "device_name",
        "Display Name": "display_name",
        "GUID": "backup_guid",
        "IMEI": "imei",
        "ICCID": "iccid",
        "Last Backup Date": "last_backup_date",
        "Phone Number": "phone_number",
        "Product Name": "product_name",
        "Product Type": "product_type",
        "Product Version": "product_version",
        "Serial Number": "serial_number",
        "Target Identifier": "target_identifier",
        "Target Type": "target_type",
        "Unique Identifier": "unique_identifier",
        "SnapshotState": "snapshot_state",
        "IsFullBackup": "is_full_backup",
        "IsEncrypted": "is_encrypted",
        "Encrypted": "encrypted",
    }
    sanitized: dict[str, object] = {}
    for source_key, output_key in allowed.items():
        if source_key in payload:
            value = payload[source_key]
            if output_key in {"is_full_backup", "is_encrypted", "encrypted"}:
                sanitized[output_key] = {"true": True, "1": True, "false": False, "0": False}.get(plist_text(value).strip().lower())
            elif isinstance(value, dt.datetime):
                sanitized[output_key] = plist_date_text(value)
            else:
                sanitized[output_key] = value if isinstance(value, bool) else plist_text(value)
    sanitized["available_key_count"] = len(payload)
    sanitized["available_keys"] = sorted(str(key) for key in payload)[:80]
    return sanitized


def build_ios_backup_parser_manifest(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    validation = as_mapping(details.get("validation_checks"))
    file_profile = as_mapping(details.get("ios_backup_file_profile"))
    scope_profile = as_mapping(details.get("ios_backup_scope_profile"))
    root_profile = as_mapping(details.get("ios_backup_root_profile"))
    root_file_profile = as_mapping(details.get("ios_backup_root_file_profile"))
    keychain_scope = as_mapping(details.get("ios_keychain_scope_profile"))
    authority_gate = as_mapping(details.get("ios_keychain_authority_gate"))
    if artifact_type == "ios-backup-file":
        viewer = "ios-manifest-file-row"
        locator_payload = {
            "file_id": optional_text(details.get("file_id")),
            "domain": optional_text(details.get("domain")),
            "logical_path": optional_text(details.get("logical_path")),
        }
    elif artifact_type == "ios-backup-source":
        viewer = "ios-backup-source-summary"
        locator_payload = {"row_count": details.get("row_count")}
    elif artifact_type == "ios-keychain-inventory":
        viewer = "ios-keychain-table-inventory"
        locator_payload = {"table_count": keychain_scope.get("table_count")}
    else:
        viewer = "ios-plist-metadata"
        locator_payload = {"plist_name": optional_text(details.get("plist_name"))}
    manifest: dict[str, object] = {
        "manifest_version": "ios-backup-parser-manifest-v1",
        "item_number": 53,
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "qc_prep_item_number": IOS_QC_PREP_ITEM_NUMBER,
        "qc_prep_item_goal": IOS_QC_PREP_GOAL,
        "qc_prep_contract": dict(IOS_QC_PREP_CONTRACT),
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        # WHY: the digest above is of Manifest.db alone; rows of its WAL need the files read together.
        **({"source_snapshot": details["source_snapshot"]} if details.get("source_snapshot") else {}),
        "source_record_id": source_record_id(details, source_index),
        "source_viewer_locator": {
            "viewer": viewer,
            "source_path": str(source_path.resolve()),
            "source_index": source_index,
            "source_record_id": source_record_id(details, source_index),
            **locator_payload,
        },
        "manifest_row": {
            "file_id": optional_text(details.get("file_id")),
            "domain": optional_text(details.get("domain")),
            "logical_path": optional_text(details.get("logical_path")),
            "category": optional_text(file_profile.get("category")),
            "flags": details.get("flags"),
        },
        "backup_scope": {
            "manifest_row_count": scope_profile.get("manifest_row_count"),
            "domain_count": scope_profile.get("domain_count"),
            "top_domains": scope_profile.get("top_domains", []),
            "risk_flag_counts": scope_profile.get("risk_counts", {}),
        },
        "backup_root": {
            "required_files_present": bool(root_profile.get("required_files_present")),
            "device_name": optional_text(root_profile.get("device_name")),
            "product_version": optional_text(root_profile.get("product_version")),
            "snapshot_state": optional_text(root_profile.get("snapshot_state")),
            "is_full_backup": root_profile.get("is_full_backup"),
            "root_file_present": bool(root_file_profile.get("present")),
        },
        "keychain_inventory": {
            "table_count": keychain_scope.get("table_count"),
            "sensitive_table_names": keychain_scope.get("sensitive_table_names", []),
            "protected_value_column_count": keychain_scope.get("protected_value_column_count"),
            "secret_reveal_allowed": authority_gate.get("secret_reveal_allowed", False),
            "values_redacted": bool(validation.get("values_redacted", True)),
        },
        "lawful_key_workflow": {
            "encrypted_backup_unlocked": bool(validation.get("encrypted_backup_unlocked", False)),
            "protected_values_redacted_by_default": not bool(validation.get("secrets_extracted")),
            "controlled_reveal_required": artifact_type == "ios-keychain-inventory",
            "controlled_reveal_performed": False,
        },
        "large_data_controls": {
            "max_ios_backup_files": MAX_IOS_BACKUP_FILES,
            "max_sqlite_tables": MAX_SQLITE_TABLES,
            "row_cap_recorded": True,
            "raw_values_redacted_by_default": True,
        },
        "commercial_blockers": [
            "encrypted-backup-unlock-workflow-evidence-required",
            "protected-data-class-validation-required",
            "trusted-ios-backup-known-answer-corpus-required",
            "application-db-payload-parser-validation-required",
        ],
        "validation_status": "implemented-usable-validation-required",
    }
    return seal_manifest(manifest)


def is_ios_backup_metadata_file(path: Path) -> bool:
    return path.name.lower() in {"manifest.db", "info.plist", "status.plist"}
