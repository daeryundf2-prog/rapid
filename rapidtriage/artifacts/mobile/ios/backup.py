"""iOS backup scope, root and file profiles, manifests and validation plan."""

from __future__ import annotations

import datetime as dt
import plistlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..._shared import PLIST_READ_ERRORS, optional_text, plist_date_text, plist_text
from ..constants import (
    MAX_IOS_BACKUP_FILES,
)
from ..helpers import (
    compute_file_sha256,
    first_truthy,
    ios_backup_file_risk_flags,
    is_message_store_name,
    looks_like_ios_backup_path,
    normalize_timestamp,
    sha256_text,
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
        "truncated_by_row_limit": len(rows) >= int(validation.get("row_limit", MAX_IOS_BACKUP_FILES) or 0),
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


def build_ios_backup_root_profile(
    manifest_path: Path,
    rows: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
) -> dict[str, object]:
    backup_root = manifest_path.parent
    required = ("Manifest.db", "Info.plist", "Status.plist")
    root_files = {name: ios_backup_root_file_profile(backup_root / name) for name in required}
    keychain_profile = ios_backup_root_file_profile(backup_root / "keychain-2.db")
    info_metadata = load_ios_plist_metadata(backup_root / "Info.plist")
    status_metadata = load_ios_plist_metadata(backup_root / "Status.plist")
    # WHY: the iOS backup format records IsEncrypted in Manifest.plist, not in Info.plist or Status.plist.
    encrypted_hint = first_truthy(
        *(
            metadata.get(key)
            for metadata in (load_ios_plist_metadata(backup_root / "Manifest.plist"), info_metadata, status_metadata)
            for key in ("is_encrypted", "encrypted")
        )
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
    missing_required = [name for name, profile in root_files.items() if not profile.get("present")]
    return {
        "profile_version": "ios-backup-root-profile-v1",
        "backup_root": str(backup_root.resolve()),
        "required_files": root_files,
        "keychain_file": keychain_profile,
        "required_files_present": not missing_required,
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
        "is_full_backup": bool(status_metadata.get("is_full_backup")),
        "encrypted_backup_state": "encrypted-or-unknown" if encrypted_hint else "not-indicated",
        "encrypted_backup_unlock": "authority-required-if-encrypted",
        "validation_status": "inventory-ready" if not missing_required and validation.get("opened_readonly") else "review-required",
        "reporting_status": "backup-root-inventory-not-content-decode",
    }


def ios_app_database_candidates(rows: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    """The files of ``Manifest.db`` whose name or kind says they are a database of an app."""
    candidates: list[dict[str, object]] = []
    for index, row in enumerate(rows):
        domain = optional_text(row.get("domain"))
        relative_path = optional_text(row.get("relativePath"))
        file_id = optional_text(row.get("fileID"))
        category = build_ios_backup_file_profile(domain, relative_path, file_id, row.get("flags"))["category"]
        lowered_path = relative_path.lower()
        if (
            Path(relative_path).suffix.lower() in {".db", ".sqlite", ".sqlite3"}
            or category in {"message-or-chat-store", "credential-or-account-candidate"}
            or any(token in lowered_path for token in ("sms", "chat", "message", "browser", "history", "contacts"))
        ):
            candidates.append(
                {
                    "source_index": index,
                    "file_id_sha256": sha256_text(file_id) if file_id else "",
                    "logical_path": f"{domain}/{relative_path}".strip("/"),
                    "category": category,
                    "payload_decode_status": "not-decoded",
                }
            )
    return candidates


def ios_backup_root_file_profile(path: Path) -> dict[str, object]:
    profile: dict[str, object] = {
        "path": str(path.resolve()),
        "name": path.name,
        "present": path.is_file(),
    }
    if path.is_file():
        stat = path.stat()
        profile.update({"size": stat.st_size, "sha256": compute_file_sha256(path)})
    return profile


def load_ios_plist_metadata(path: Path) -> dict[str, object]:
    if not path.is_file():
        return {}
    try:
        payload = plistlib.loads(path.read_bytes())
        return sanitize_ios_plist(payload) if isinstance(payload, Mapping) else {}
    except PLIST_READ_ERRORS:
        return {}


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
            if isinstance(value, dt.datetime):
                sanitized[output_key] = plist_date_text(value)
            else:
                sanitized[output_key] = value if isinstance(value, bool) else plist_text(value)
    sanitized["available_key_count"] = len(payload)
    sanitized["available_keys"] = sorted(str(key) for key in payload)[:80]
    return sanitized


def is_ios_backup_metadata_file(path: Path) -> bool:
    return path.name in {"Manifest.db", "Info.plist", "Status.plist"} and looks_like_ios_backup_path(path)
