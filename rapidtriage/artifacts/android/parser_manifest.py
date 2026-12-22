"""Parser manifest shared by APK and app-data rows, and its stable hash."""

from __future__ import annotations

import hashlib
import json

from .constants import (
    ANDROID_QC_PREP_CONTRACT,
    ANDROID_QC_PREP_GOAL,
    ANDROID_QC_PREP_ITEM_NUMBER,
    APK_STRING_SCAN_LIMIT,
    FUNCTIONAL_EXPANSION_BATCH_ID,
    MAX_ANDROID_SQLITE_COLUMNS,
    MAX_ANDROID_SQLITE_TABLES,
    MAX_APP_DATA_FILES,
)


def build_android_parser_manifest(details: dict[str, object]) -> dict[str, object]:
    apk_profile = details.get("apk_analysis_profile") if isinstance(details.get("apk_analysis_profile"), dict) else {}
    app_data_profile = (
        details.get("android_app_data_profile") if isinstance(details.get("android_app_data_profile"), dict) else {}
    )
    sqlite_inventory = (
        app_data_profile.get("sqlite_schema_inventory")
        if isinstance(app_data_profile.get("sqlite_schema_inventory"), dict)
        else {}
    )
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    artifact_type = "android-app-data" if details.get("source_format") == "android-export-file" else "android-apk"
    viewer = "android-app-data-inventory" if artifact_type == "android-app-data" else "android-apk-inventory"
    manifest: dict[str, object] = {
        "manifest_version": "android-backup-app-data-parser-manifest-v1",
        "item_number": 54,
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "qc_prep_item_number": ANDROID_QC_PREP_ITEM_NUMBER,
        "qc_prep_item_goal": ANDROID_QC_PREP_GOAL,
        "qc_prep_contract": dict(ANDROID_QC_PREP_CONTRACT),
        "artifact_type": artifact_type,
        "source_path": str(details.get("source_path") or ""),
        "source_format": str(details.get("source_format") or ""),
        "source_size": int(details.get("source_size") or 0),
        "source_sha256": str(hashes.get("sha256") or ""),
        "package": str(details.get("package") or ""),
        "data_category": str(details.get("data_category") or ""),
        "source_viewer_locator": {
            "viewer": viewer,
            "source_path": str(details.get("source_path") or ""),
            "package": str(details.get("package") or ""),
            "source_format": str(details.get("source_format") or ""),
        },
        "apk_inventory": {
            "manifest_format": str(details.get("manifest_format") or ""),
            "permission_count": len(details.get("permissions") or []) if isinstance(details.get("permissions"), list) else 0,
            "dangerous_permission_count": len(details.get("dangerous_permissions") or [])
            if isinstance(details.get("dangerous_permissions"), list)
            else 0,
            "component_counts": details.get("component_counts") if isinstance(details.get("component_counts"), dict) else {},
            "dex_count": int(details.get("dex_count") or 0),
            "native_library_count": int(details.get("native_library_count") or 0),
            "signing_inventory_present": isinstance(details.get("apk_signing_inventory"), dict),
            "risk_score": int(details.get("risk_score") or 0),
            "analysis_profile_status": apk_profile.get("validation_status", "inventory-only"),
        },
        "app_data_inventory": {
            "candidate_store_family": app_data_profile.get("candidate_store_family", ""),
            "sqlite_opened_readonly": bool(sqlite_inventory.get("opened_readonly")),
            "sqlite_table_count": int(sqlite_inventory.get("table_count") or 0),
            "sqlite_total_row_count": int(sqlite_inventory.get("total_row_count") or 0),
            "values_redacted": bool(sqlite_inventory.get("values_redacted", True)),
            "source_layout": (
                app_data_profile.get("source_layout_profile", {}).get("layout")
                if isinstance(app_data_profile.get("source_layout_profile"), dict)
                else ""
            ),
            "artifact_family_matrix": app_data_profile.get("artifact_family_matrix", {}),
        },
        "secret_and_schema_boundary": {
            "secret_values_extracted": bool(
                details.get("validation_checks", {}).get("secret_values_extracted")
                if isinstance(details.get("validation_checks"), dict)
                else False
            ),
            "encrypted_store_decryption": False,
            "deleted_record_recovery": False,
            "app_specific_schema_validated": bool(
                details.get("validation_checks", {}).get("app_schema_validated")
                if isinstance(details.get("validation_checks"), dict)
                else False
            ),
        },
        "large_data_controls": {
            "apk_string_scan_limit": APK_STRING_SCAN_LIMIT,
            "max_app_data_files": MAX_APP_DATA_FILES,
            "max_android_sqlite_tables": MAX_ANDROID_SQLITE_TABLES,
            "max_android_sqlite_columns": MAX_ANDROID_SQLITE_COLUMNS,
            "raw_values_redacted_by_default": True,
        },
        "commercial_blockers": [
            "android-backup-payload-decoder-required",
            "app-specific-schema-known-answer-required",
            "binary-manifest-and-signature-chain-validation-required",
            "deleted-record-and-encrypted-store-validation-required",
        ],
        "validation_status": "implemented-usable-validation-required",
    }
    manifest["manifest_sha256"] = stable_android_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def stable_android_json_sha256(value: dict[str, object] | list[object] | str) -> str:
    if isinstance(value, str):
        payload = value
    else:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()
