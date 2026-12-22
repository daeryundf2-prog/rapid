"""Functional profile and uplift evidence of cloud export rows."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import mapping_field, optional_text
from .constants import (
    CLOUD_PROVIDER_EXPORTS,
    CLOUD_REPORT_GRADE_BLOCKERS,
    CLOUD_TRUSTED_DIFF_BLOCKERS,
    CLOUD_TRUSTED_DIFF_TOOLS,
    FUNCTIONAL_EXPANSION_BATCH_ID,
)
from .evidence_refs import (
    cloud_manifest_refs,
    provider_export_controls,
    review_viewer_controls_present,
)
from .review import (
    cloud_qc_prep_contracts,
    cloud_qc_prep_item_numbers,
    cloud_reportability_decision,
    cloud_validation_matrix,
)


def cloud_export_import_functional_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    validation_checks: Mapping[str, object],
    details: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    export_manifest = mapping_field(details, "cloud_export_import_manifest")
    archive_manifest = mapping_field(details, "cloud_archive_manifest")
    provider_passed: dict[str, bool] = {}
    provider_failed: dict[str, bool] = {}
    export = CLOUD_PROVIDER_EXPORTS.get(family)
    if export:
        label = export.replace("_", "-")
        parser_manifest = mapping_field(details, f"{export}_parser_manifest")
        validation_plan = mapping_field(details, f"{export}_report_grade_validation_plan")
        row_citation = mapping_field(parser_manifest, "row_citation")
        provider_passed = {
            f"{label}-parser-manifest-emitted": bool(parser_manifest),
            f"{label}-report-grade-validation-plan-emitted": bool(validation_plan),
            f"{label}-source-locator-emitted": isinstance(row_citation.get("source_viewer_locator"), Mapping),
        }
        provider_failed = {
            f"{label}-parser-manifest-not-emitted": not parser_manifest,
            f"{label}-report-grade-validation-plan-not-emitted": not validation_plan,
        }
    failed_checks = [
        check
        for check, failed in {
            "provider-export-scope-not-verified": not validation_checks.get("provider_scope_verified"),
            "original-cloud-export-hash-not-verified": not validation_checks.get("original_export_hash_verified"),
            "provider-known-answer-corpus-required": not validation_checks.get("provider_known_answer_validated"),
            "cloud-export-import-manifest-not-emitted": not export_manifest,
            **provider_failed,
            "trusted-provider-export-diff-required": trusted_diff.get("status") != "pass",
        }.items()
        if failed
    ]
    return {
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "item_number": 55,
        "qc_prep_item_numbers": cloud_qc_prep_item_numbers(family),
        "qc_prep_contracts": cloud_qc_prep_contracts(family),
        "implementation_track": "cloud-export-import-provider-matrix",
        "status": "usable-internal-triage-not-provider-complete",
        "family": family,
        "service": service,
        "artifact_type": artifact_type,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "implemented_controls": {
            "google_takeout_gmail_drive_photos_location_inventory": family == "google",
            "icloud_photos_files_account_inventory": family == "apple-icloud",
            "m365_teams_onedrive_sharepoint_inventory": family == "microsoft-365",
            "provider_specific_schema_warning": True,
            "source_hash_preserved": bool(source_hashes.get("sha256")),
            "provider_export_scope_verified": bool(validation_checks.get("provider_scope_verified")),
            "deleted_cloud_object_recovery": False,
            "tenant_permission_graph_complete": False,
            "strategy_track": optional_text(
                mapping_field(details, "cloud_provider_strategy_profile").get("selected_track")
            ),
            "cloud_export_import_manifest_hash": optional_text(export_manifest.get("manifest_sha256")),
            "cloud_export_import_manifest_emitted": bool(export_manifest),
            "source_viewer_locator_emitted": isinstance(export_manifest.get("source_viewer_locator"), Mapping),
            **provider_export_controls(details, "google_takeout"),
            **provider_export_controls(details, "icloud_export"),
            **provider_export_controls(details, "m365_export"),
            "cloud_archive_manifest_hash": optional_text(archive_manifest.get("manifest_sha256")),
            "cloud_archive_manifest_emitted": bool(archive_manifest),
            "cloud_archive_entry_count": int(details.get("archive_entry_count") or 0),
            "cloud_archive_json_entry_count": int(details.get("archive_json_entry_count") or 0),
        },
        "source_subject_or_object": optional_text(
            details.get("subject") or details.get("file_name") or details.get("chat_id") or details.get("account_email")
        ),
        "trusted_diff_status": str(trusted_diff.get("status") or "not-attached"),
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "cloud-export-import-manifest-emitted": bool(export_manifest),
                "cloud-export-source-locator-emitted": isinstance(export_manifest.get("source_viewer_locator"), Mapping),
                **provider_passed,
                "cloud-provider-archive-manifest-emitted": bool(archive_manifest),
                "cloud-source-hash-preserved": bool(source_hashes.get("sha256")),
            }.items()
            if passed
        ],
        "failed_validation_check_ids": failed_checks,
        "ready_for_court_report": False,
        "next_internal_step": "Attach provider export manifest/scope proof and known-answer exports for each claimed provider family.",
    }


def cloud_commercial_uplift_evidence(
    *,
    gap_ids: list[str],
    family: str,
    service: str,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    validation_checks: Mapping[str, object],
    issue_matrix: list[dict[str, object]],
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
    source_path: str,
) -> dict[str, object]:
    matrix = cloud_validation_matrix(validation_checks, source_hashes)
    trusted_diff = mapping_field(details, "cloud_trusted_diff")
    item_numbers = sorted(
        int(gap_id.lstrip("#"))
        for gap_id in gap_ids
        if gap_id.startswith("#") and gap_id.lstrip("#").isdigit()
    )
    objectives = {
        37: "Expose Google Takeout/Gmail/Drive/Activity export evidence and selected-products/export-scope blockers.",
        38: "Expose iCloud account/file/photo export evidence and ADP/shared-album/container blockers.",
        39: "Expose Microsoft 365/Teams/OneDrive/SharePoint export evidence and eDiscovery/permissions/retention blockers.",
    }
    source_refs = [
        f"source_path:{source_path}",
        f"source_index:{source_index}",
        f"source_sha256:{source_hashes.get('sha256', '')}",
        f"family:{family}",
        f"service:{service}",
        f"artifact_type:{artifact_type}",
    ]
    export_manifest = mapping_field(details, "cloud_export_import_manifest")
    source_refs.extend(cloud_manifest_refs(details))
    for key in ("subject", "file_name", "chat_id", "operation", "account_email", "message_id", "file_id"):
        value = optional_text(details.get(key))
        if value:
            source_refs.append(f"{key}:{value}")
    provider_controls: dict[str, object] = {}
    for export in CLOUD_PROVIDER_EXPORTS.values():
        provider_controls.update(provider_export_controls(details, export))
        provider_controls[f"{export}_viewer_controls_present"] = review_viewer_controls_present(details, export)
    passed_validation_matrix_ids = [str(item.get("id")) for item in matrix if item.get("passed")]
    failed_validation_matrix_ids = [str(item.get("id")) for item in matrix if not item.get("passed")]
    passed_issue_matrix_ids = [str(item.get("id")) for item in issue_matrix if item.get("passed")]
    failed_issue_matrix_ids = [str(item.get("id")) for item in issue_matrix if not item.get("passed")]
    return {
        "batch_id": "commercial-uplift-036-040",
        "item_numbers": item_numbers,
        "qc_prep_item_numbers": cloud_qc_prep_item_numbers(family),
        "qc_prep_contracts": cloud_qc_prep_contracts(family),
        "implementation_track": "cloud-export-provider-validation",
        "objective": " ".join(objectives[number] for number in item_numbers if number in objectives),
        "reportability_decision": cloud_reportability_decision(
            item_numbers=item_numbers,
            family=family,
            service=service,
            validation_checks=validation_checks,
            failed_validation_matrix_ids=failed_validation_matrix_ids,
            failed_issue_matrix_ids=failed_issue_matrix_ids,
            report_grade=report_grade,
            details=details,
            trusted_diff=trusted_diff,
        ),
        "source_refs": source_refs,
        "cloud_provider_strategy_profile": dict(mapping_field(details, "cloud_provider_strategy_profile")),
        "functional_priority_profile": cloud_export_import_functional_profile(
            family=family,
            service=service,
            artifact_type=artifact_type,
            source_index=source_index,
            source_hashes=source_hashes,
            validation_checks=validation_checks,
            details=details,
            trusted_diff=trusted_diff,
        ),
        "passed_validation_matrix_ids": passed_validation_matrix_ids,
        "failed_validation_matrix_ids": failed_validation_matrix_ids,
        "passed_issue_matrix_ids": passed_issue_matrix_ids,
        "failed_issue_matrix_ids": failed_issue_matrix_ids,
        "trusted_diff": dict(trusted_diff) if trusted_diff else {
            "status": "missing",
            "blocker_ids": [
                CLOUD_TRUSTED_DIFF_BLOCKERS[number]
                for number in item_numbers
                if number in CLOUD_TRUSTED_DIFF_BLOCKERS
            ],
            "required_tools": {
                str(number): sorted(CLOUD_TRUSTED_DIFF_TOOLS[number])
                for number in item_numbers
                if number in CLOUD_TRUSTED_DIFF_TOOLS
            },
        },
        "report_grade_status": str(report_grade.get("status") or ""),
        "commercial_blockers": list(report_grade.get("blockers") or CLOUD_REPORT_GRADE_BLOCKERS),
        "large_data_controls": {
            "provider_export_scope_verified": bool(validation_checks.get("provider_scope_verified")),
            "original_export_hash_verified": bool(validation_checks.get("original_export_hash_verified")),
            "google_takeout_review_profile_present": bool(details.get("google_takeout_review_profile")),
            "icloud_export_review_profile_present": bool(details.get("icloud_export_review_profile")),
            "m365_export_review_profile_present": bool(details.get("m365_export_review_profile")),
            "collaboration_message_review_profile_present": bool(details.get("collaboration_message_review_profile")),
            "cloud_export_import_manifest_hash": optional_text(export_manifest.get("manifest_sha256")),
            "cloud_export_source_locator_present": isinstance(export_manifest.get("source_viewer_locator"), Mapping),
            **provider_controls,
            "deleted_cloud_object_recovery": False,
            "tenant_permission_graph_complete": False,
            "known_answer_cloud_corpus_required": True,
        },
        "next_internal_step": "Add provider-specific export manifests, sidecar merge validation, sharing/retention graph capture, and provider known-answer corpora.",
        "external_evidence_required": True,
    }
