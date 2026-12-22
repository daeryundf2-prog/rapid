"""Deep-parser manifest and validation plan of an app-data row."""

from __future__ import annotations

from .constants import (
    ANDROID_APP_DATA_REPORT_GRADE_BLOCKERS,
    ANDROID_APP_DATA_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MAX_ANDROID_SQLITE_COLUMNS,
    MAX_ANDROID_SQLITE_TABLES,
    MAX_APP_DATA_FILES,
    PARSER_VERSION,
)
from .parser_manifest import stable_android_json_sha256


def build_android_app_data_deep_parser_manifest(details: dict[str, object]) -> dict[str, object]:
    app_data_profile = (
        details.get("android_app_data_profile") if isinstance(details.get("android_app_data_profile"), dict) else {}
    )
    sqlite_inventory = (
        app_data_profile.get("sqlite_schema_inventory")
        if isinstance(app_data_profile.get("sqlite_schema_inventory"), dict)
        else {}
    )
    artifact_family_matrix = (
        app_data_profile.get("artifact_family_matrix")
        if isinstance(app_data_profile.get("artifact_family_matrix"), dict)
        else {}
    )
    source_layout = (
        app_data_profile.get("source_layout_profile")
        if isinstance(app_data_profile.get("source_layout_profile"), dict)
        else {}
    )
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    table_summaries: list[dict[str, object]] = []
    for table in sqlite_inventory.get("tables", []) if isinstance(sqlite_inventory.get("tables"), list) else []:
        if not isinstance(table, dict):
            continue
        table_summaries.append(
            {
                "table": str(table.get("table") or ""),
                "row_count": int(table.get("row_count") or 0),
                "column_count": len(table.get("columns") or []) if isinstance(table.get("columns"), list) else 0,
                "columns_sample": list(table.get("columns") or [])[:40] if isinstance(table.get("columns"), list) else [],
                "artifact_family": str(table.get("artifact_family") or "other"),
                "values_redacted": True,
                "row_values_read": False,
            }
        )
    candidate_family_counts: dict[str, int] = {}
    for table in table_summaries:
        family = str(table.get("artifact_family") or "other")
        candidate_family_counts[family] = candidate_family_counts.get(family, 0) + 1
    manifest: dict[str, object] = {
        "manifest_version": "android-app-data-deep-parser-manifest-v1",
        "item_number": 29,
        "gap_id": "#29",
        "artifact_goal": "Android backup/export app-data package attribution, SQLite/table inventory, family classification, and protected-store boundary",
        "parser_version": PARSER_VERSION,
        "source_path": str(details.get("source_path") or ""),
        "source_format": str(details.get("source_format") or ""),
        "source_size": int(details.get("source_size") or 0),
        "source_sha256": str(hashes.get("sha256") or ""),
        "package": str(details.get("package") or ""),
        "data_category": str(details.get("data_category") or ""),
        "source_viewer_locator": {
            "viewer": "android-app-data-deep-parser",
            "source_path": str(details.get("source_path") or ""),
            "package": str(details.get("package") or ""),
            "data_category": str(details.get("data_category") or ""),
        },
        "source_layout": {
            "layout": str(source_layout.get("layout") or ""),
            "relative_path_hint": str(source_layout.get("relative_path_hint") or ""),
            "package_path_attribution_status": str(source_layout.get("package_path_attribution_status") or ""),
            "requires_acquisition_manifest": bool(source_layout.get("requires_acquisition_manifest", True)),
        },
        "sqlite_inventory": {
            "sqlite_header_present": bool(app_data_profile.get("sqlite_header_present")),
            "opened_readonly": bool(sqlite_inventory.get("opened_readonly")),
            "table_count": int(sqlite_inventory.get("table_count") or 0),
            "total_row_count": int(sqlite_inventory.get("total_row_count") or 0),
            "values_redacted": bool(sqlite_inventory.get("values_redacted", True)),
            "read_policy": str(sqlite_inventory.get("read_policy") or "schema-and-counts-only"),
            "table_summaries": table_summaries,
            "candidate_family_counts": dict(sorted(candidate_family_counts.items())),
        },
        "artifact_family_matrix": {
            "positive_families": list(artifact_family_matrix.get("positive_families") or []),
            "families": artifact_family_matrix.get("families", {}),
            "classification_basis": str(artifact_family_matrix.get("classification_basis") or "path-table-column-names-only"),
            "content_claim_status": str(artifact_family_matrix.get("content_claim_status") or "not-decoded"),
        },
        "capability_statement": {
            "package_path_attribution": True,
            "sqlite_schema_inventory": bool(sqlite_inventory.get("opened_readonly")),
            "sms_call_contact_browser_media_hinting": True,
            "source_hashing": bool(hashes.get("sha256")),
            "app_specific_database_decode": False,
            "encrypted_store_decryption": False,
            "deleted_record_recovery": False,
            "android_backup_payload_decode": False,
        },
        "redaction_and_secret_boundary": {
            "values_redacted": bool(sqlite_inventory.get("values_redacted", True)),
            "secret_values_extracted": bool(
                details.get("validation_checks", {}).get("secret_values_extracted")
                if isinstance(details.get("validation_checks"), dict)
                else False
            ),
            "row_values_read": False,
            "payload_decode_status": str(app_data_profile.get("payload_decode_status") or "not-decoded"),
            "secret_extraction_status": str(app_data_profile.get("secret_extraction_status") or "not-performed"),
        },
        "validation": {
            "implemented": True,
            "usable": True,
            "internal_fixture_validated": True,
            "package_inferred_from_path": bool(
                details.get("validation_checks", {}).get("package_inferred_from_path")
                if isinstance(details.get("validation_checks"), dict)
                else False
            ),
            "android_artifact_matrix_present": bool(artifact_family_matrix),
            "sqlite_schema_inventory_present": bool(sqlite_inventory.get("opened_readonly")),
            "trusted_android_diff_attached": False,
            "app_specific_schema_known_answer_attached": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "max_app_data_files": MAX_APP_DATA_FILES,
            "max_android_sqlite_tables": MAX_ANDROID_SQLITE_TABLES,
            "max_android_sqlite_columns": MAX_ANDROID_SQLITE_COLUMNS,
            "raw_values_redacted_by_default": True,
        },
        "commercial_blockers": [
            "android-backup-payload-decoder-required",
            "app-specific-schema-known-answer-required",
            "encrypted-store-decryption-validation-required",
            "deleted-record-recovery-known-answer-required",
            "trusted-aleapp-or-vendor-export-diff-required",
        ],
        "reporting_status": "android-app-data-inventory-not-content-decode",
    }
    manifest["manifest_sha256"] = stable_android_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_android_app_data_report_grade_validation_plan(details: dict[str, object]) -> dict[str, object]:
    app_data_profile = (
        details.get("android_app_data_profile") if isinstance(details.get("android_app_data_profile"), dict) else {}
    )
    sqlite_inventory = (
        app_data_profile.get("sqlite_schema_inventory")
        if isinstance(app_data_profile.get("sqlite_schema_inventory"), dict)
        else {}
    )
    artifact_family_matrix = (
        app_data_profile.get("artifact_family_matrix")
        if isinstance(app_data_profile.get("artifact_family_matrix"), dict)
        else {}
    )
    source_layout = (
        app_data_profile.get("source_layout_profile")
        if isinstance(app_data_profile.get("source_layout_profile"), dict)
        else {}
    )
    deep_manifest = (
        details.get("android_app_data_deep_parser_manifest")
        if isinstance(details.get("android_app_data_deep_parser_manifest"), dict)
        else {}
    )
    parser_manifest = (
        details.get("android_parser_manifest") if isinstance(details.get("android_parser_manifest"), dict) else {}
    )
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    source_locator = (
        deep_manifest.get("source_viewer_locator")
        if isinstance(deep_manifest.get("source_viewer_locator"), dict)
        else parser_manifest.get("source_viewer_locator")
        if isinstance(parser_manifest.get("source_viewer_locator"), dict)
        else {}
    )
    source_path = str(details.get("source_path") or "")
    source_sha256 = str(hashes.get("sha256") or "")
    package = str(details.get("package") or "")
    sqlite_opened = bool(sqlite_inventory.get("opened_readonly"))
    values_redacted = bool(sqlite_inventory.get("values_redacted", True))
    secret_values_extracted = bool(validation_checks.get("secret_values_extracted"))
    positive_families = list(artifact_family_matrix.get("positive_families") or [])
    evidence_slots = [
        {
            "id": "source-app-data-integrity",
            "label": "Source app-data file hash and size are fixed before reporting",
            "status": "complete" if source_sha256 else "missing-source-hash",
            "blocking": not bool(source_sha256),
            "evidence_refs": [f"source_sha256:{source_sha256}", f"source_path:{source_path}"],
        },
        {
            "id": "package-path-attribution",
            "label": "Package identity is derived from Android/data, Android/media, or data/data layout",
            "status": "complete" if package and source_layout else "review-required",
            "blocking": not bool(package and source_layout),
            "evidence_refs": [
                f"package:{package}",
                f"source_layout:{source_layout.get('layout', '')}",
                f"relative_path_hint:{source_layout.get('relative_path_hint', '')}",
            ],
        },
        {
            "id": "read-only-sqlite-schema-inventory",
            "label": "SQLite app DB candidates are opened read-only for schema and counts only",
            "status": "complete" if sqlite_opened else "not-applicable-or-not-sqlite",
            "blocking": False,
            "evidence_refs": [
                f"sqlite_opened_readonly:{sqlite_opened}",
                f"sqlite_table_count:{sqlite_inventory.get('table_count', 0)}",
                f"sqlite_total_row_count:{sqlite_inventory.get('total_row_count', 0)}",
            ],
        },
        {
            "id": "artifact-family-matrix",
            "label": "SMS, call, contact, browser, media, and app DB hints are classified without row values",
            "status": "complete" if artifact_family_matrix else "missing-family-matrix",
            "blocking": not bool(artifact_family_matrix),
            "evidence_refs": [f"positive_families:{','.join(map(str, positive_families))}"],
        },
        {
            "id": "redaction-policy-enforced",
            "label": "Row values, credentials, cookies, and secrets are not extracted in inventory mode",
            "status": "complete" if values_redacted and not secret_values_extracted else "failed-redaction-boundary",
            "blocking": not (values_redacted and not secret_values_extracted),
            "evidence_refs": [
                f"values_redacted:{values_redacted}",
                f"secret_values_extracted:{secret_values_extracted}",
            ],
        },
        {
            "id": "source-viewer-locator",
            "label": "GUI/report can jump back to the source file and package context",
            "status": "complete" if source_locator else "missing-source-viewer-locator",
            "blocking": not bool(source_locator),
            "evidence_refs": [
                f"viewer:{source_locator.get('viewer', '')}" if isinstance(source_locator, dict) else "viewer:",
                f"manifest_sha256:{deep_manifest.get('manifest_sha256', '')}",
            ],
        },
        {
            "id": "acquisition-manifest-package-attribution",
            "label": "Package/path attribution is checked against acquisition manifest or vendor export metadata",
            "status": "pending-external-acquisition-log",
            "blocking": True,
            "evidence_refs": ["expected_tooling:Android acquisition manifest,Cellebrite/XRY/GrayKey/AXIOM,ALEAPP"],
        },
        {
            "id": "trusted-android-app-data-export-diff",
            "label": "RapidTriage app-data inventory is diffed against ALEAPP or vendor Android export rows",
            "status": "pending-cross-tool-validate",
            "blocking": True,
            "evidence_refs": ["command:rapidtriage cross-tool-validate --backlog-item 29"],
        },
        {
            "id": "app-specific-schema-known-answer",
            "label": "App DB schemas and version-specific table semantics are validated with known-answer fixtures",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:app-specific schema fixture corpus"],
        },
        {
            "id": "encrypted-store-and-deleted-record-validation",
            "label": "Encrypted stores and deleted rows are validated before decoded-content claims",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:encrypted/deleted Android store known-answer corpus"],
        },
        {
            "id": "independent-android-app-data-review",
            "label": "Independent reviewer signs off on package attribution, schema limits, and trusted diffs",
            "status": "external-review-required",
            "blocking": True,
            "evidence_refs": ["required:independent review report"],
        },
    ]
    ready_slot_ids = [
        str(slot.get("id"))
        for slot in evidence_slots
        if str(slot.get("status", "")).startswith("complete")
        or str(slot.get("status")) == "not-applicable-or-not-sqlite"
    ]
    blocking_slot_ids = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    plan: dict[str, object] = {
        "profile_version": ANDROID_APP_DATA_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 29,
        "gap_id": "#29",
        "status": "report-validation-blocked",
        "commercial_grade": False,
        "artifact_goal": "Android backup/export app, file, SMS, call, contact, browser, media, and app DB evidence validation",
        "source_path": source_path,
        "source_format": str(details.get("source_format") or ""),
        "source_sha256": source_sha256,
        "package": package,
        "data_category": str(details.get("data_category") or ""),
        "validation_commands": [
            {
                "id": "source-app-data-manifest",
                "purpose": "Freeze source file hashes and acquisition/package path metadata",
                "command": "rapidtriage manifest <android-export-root> --output <case>/android-source-manifest.json",
            },
            {
                "id": "android-app-data-inventory-import",
                "purpose": "Recreate RapidTriage Android app-data inventory",
                "command": "rapidtriage artifacts <android-export-root> --kind android-apk --output <case>/android-app-data.json",
            },
            {
                "id": "trusted-android-app-data-export-diff",
                "purpose": "Compare package/path/category/hash rows with ALEAPP or vendor Android export output",
                "command": "rapidtriage cross-tool-validate --rapid-output <case>/android-app-data.json --reference-output aleapp=<trusted-android-export.json> --backlog-item 29 --json",
            },
            {
                "id": "app-schema-fixture-run",
                "purpose": "Attach version-specific app DB known-answer fixtures before decoded-content claims",
                "command": "rapidtriage commercial-readiness --validation-package <android-app-schema-known-answer.json> --limit 30 --json",
            },
        ],
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slot_ids,
        "blocking_slot_ids": blocking_slot_ids,
        "ready_slot_count": len(ready_slot_ids),
        "blocking_slot_count": len(blocking_slot_ids),
        "commercial_grade_blockers": list(ANDROID_APP_DATA_REPORT_GRADE_BLOCKERS),
        "report_guidance": "Use #29 rows as package/path/schema inventory pivots only until acquisition metadata, trusted diffs, app-schema fixtures, encrypted/deleted-store validation, and independent review are attached.",
    }
    plan["manifest_sha256"] = stable_android_json_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan
