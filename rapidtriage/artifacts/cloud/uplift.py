"""Functional profile and uplift evidence of cloud export rows."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import (
    CLOUD_REPORT_GRADE_BLOCKERS,
    CLOUD_TRUSTED_DIFF_BLOCKERS,
    CLOUD_TRUSTED_DIFF_TOOLS,
    FUNCTIONAL_EXPANSION_BATCH_ID,
)
from .review import (
    cloud_qc_prep_contracts,
    cloud_qc_prep_item_numbers,
    cloud_reportability_decision,
    cloud_validation_matrix,
)
from .values import optional_text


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
    export_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    google_manifest = (
        details.get("google_takeout_parser_manifest")
        if isinstance(details.get("google_takeout_parser_manifest"), Mapping)
        else {}
    )
    google_report_plan = (
        details.get("google_takeout_report_grade_validation_plan")
        if isinstance(details.get("google_takeout_report_grade_validation_plan"), Mapping)
        else {}
    )
    icloud_manifest = (
        details.get("icloud_export_parser_manifest")
        if isinstance(details.get("icloud_export_parser_manifest"), Mapping)
        else {}
    )
    icloud_report_plan = (
        details.get("icloud_export_report_grade_validation_plan")
        if isinstance(details.get("icloud_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    m365_manifest = (
        details.get("m365_export_parser_manifest")
        if isinstance(details.get("m365_export_parser_manifest"), Mapping)
        else {}
    )
    m365_report_plan = (
        details.get("m365_export_report_grade_validation_plan")
        if isinstance(details.get("m365_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    archive_manifest = (
        details.get("cloud_archive_manifest")
        if isinstance(details.get("cloud_archive_manifest"), Mapping)
        else {}
    )
    failed_checks = [
        check
        for check, failed in {
            "provider-export-scope-not-verified": not validation_checks.get("provider_scope_verified"),
            "original-cloud-export-hash-not-verified": not validation_checks.get("original_export_hash_verified"),
            "provider-known-answer-corpus-required": not validation_checks.get("provider_known_answer_validated"),
            "cloud-export-import-manifest-not-emitted": not export_manifest,
            "google-takeout-parser-manifest-not-emitted": family == "google" and not google_manifest,
            "google-takeout-report-grade-validation-plan-not-emitted": family == "google"
            and not google_report_plan,
            "icloud-export-parser-manifest-not-emitted": family == "apple-icloud" and not icloud_manifest,
            "icloud-export-report-grade-validation-plan-not-emitted": family == "apple-icloud"
            and not icloud_report_plan,
            "m365-export-parser-manifest-not-emitted": family == "microsoft-365" and not m365_manifest,
            "m365-export-report-grade-validation-plan-not-emitted": family == "microsoft-365"
            and not m365_report_plan,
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
                details.get("cloud_provider_strategy_profile", {}).get("selected_track")
                if isinstance(details.get("cloud_provider_strategy_profile"), Mapping)
                else ""
            ),
            "cloud_export_import_manifest_hash": optional_text(export_manifest.get("manifest_sha256")),
            "cloud_export_import_manifest_emitted": bool(export_manifest),
            "source_viewer_locator_emitted": isinstance(export_manifest.get("source_viewer_locator"), Mapping),
            "google_takeout_parser_manifest_hash": optional_text(google_manifest.get("manifest_sha256")),
            "google_takeout_report_grade_validation_plan_hash": optional_text(
                google_report_plan.get("manifest_sha256")
            ),
            "google_takeout_report_grade_ready_slot_count": int(google_report_plan.get("ready_slot_count") or 0),
            "google_takeout_report_grade_blocking_slot_count": int(
                google_report_plan.get("blocking_slot_count") or 0
            ),
            "google_takeout_source_row_citation_present": bool(
                isinstance(google_manifest.get("row_citation"), Mapping)
                and google_manifest.get("row_citation", {}).get("row_hash")
            ),
            "icloud_export_parser_manifest_hash": optional_text(icloud_manifest.get("manifest_sha256")),
            "icloud_export_report_grade_validation_plan_hash": optional_text(
                icloud_report_plan.get("manifest_sha256")
            ),
            "icloud_export_report_grade_ready_slot_count": int(icloud_report_plan.get("ready_slot_count") or 0),
            "icloud_export_report_grade_blocking_slot_count": int(
                icloud_report_plan.get("blocking_slot_count") or 0
            ),
            "icloud_export_source_row_citation_present": bool(
                isinstance(icloud_manifest.get("row_citation"), Mapping)
                and icloud_manifest.get("row_citation", {}).get("row_hash")
            ),
            "m365_export_parser_manifest_hash": optional_text(m365_manifest.get("manifest_sha256")),
            "m365_export_report_grade_validation_plan_hash": optional_text(
                m365_report_plan.get("manifest_sha256")
            ),
            "m365_export_report_grade_ready_slot_count": int(m365_report_plan.get("ready_slot_count") or 0),
            "m365_export_report_grade_blocking_slot_count": int(
                m365_report_plan.get("blocking_slot_count") or 0
            ),
            "m365_export_source_row_citation_present": bool(
                isinstance(m365_manifest.get("row_citation"), Mapping)
                and m365_manifest.get("row_citation", {}).get("row_hash")
            ),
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
                "google-takeout-parser-manifest-emitted": family == "google" and bool(google_manifest),
                "google-takeout-report-grade-validation-plan-emitted": family == "google"
                and bool(google_report_plan),
                "google-takeout-source-locator-emitted": family == "google"
                and isinstance(google_manifest.get("row_citation"), Mapping)
                and isinstance(google_manifest.get("row_citation", {}).get("source_viewer_locator"), Mapping),
                "icloud-export-parser-manifest-emitted": family == "apple-icloud" and bool(icloud_manifest),
                "icloud-export-report-grade-validation-plan-emitted": family == "apple-icloud"
                and bool(icloud_report_plan),
                "icloud-export-source-locator-emitted": family == "apple-icloud"
                and isinstance(icloud_manifest.get("row_citation"), Mapping)
                and isinstance(icloud_manifest.get("row_citation", {}).get("source_viewer_locator"), Mapping),
                "m365-export-parser-manifest-emitted": family == "microsoft-365" and bool(m365_manifest),
                "m365-export-report-grade-validation-plan-emitted": family == "microsoft-365"
                and bool(m365_report_plan),
                "m365-export-source-locator-emitted": family == "microsoft-365"
                and isinstance(m365_manifest.get("row_citation"), Mapping)
                and isinstance(m365_manifest.get("row_citation", {}).get("source_viewer_locator"), Mapping),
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
    matrix = cloud_validation_matrix(validation_checks)
    trusted_diff = details.get("cloud_trusted_diff") if isinstance(details.get("cloud_trusted_diff"), Mapping) else {}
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
    export_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    if export_manifest.get("manifest_sha256"):
        source_refs.append(f"cloud_export_manifest_sha256:{export_manifest['manifest_sha256']}")
    google_manifest = (
        details.get("google_takeout_parser_manifest")
        if isinstance(details.get("google_takeout_parser_manifest"), Mapping)
        else {}
    )
    if google_manifest.get("manifest_sha256"):
        source_refs.append(f"google_takeout_parser_manifest_sha256:{google_manifest['manifest_sha256']}")
    google_report_plan = (
        details.get("google_takeout_report_grade_validation_plan")
        if isinstance(details.get("google_takeout_report_grade_validation_plan"), Mapping)
        else {}
    )
    if google_report_plan.get("manifest_sha256"):
        source_refs.append(
            f"google_takeout_report_grade_validation_plan_sha256:{google_report_plan['manifest_sha256']}"
        )
    icloud_manifest = (
        details.get("icloud_export_parser_manifest")
        if isinstance(details.get("icloud_export_parser_manifest"), Mapping)
        else {}
    )
    if icloud_manifest.get("manifest_sha256"):
        source_refs.append(f"icloud_export_parser_manifest_sha256:{icloud_manifest['manifest_sha256']}")
    icloud_report_plan = (
        details.get("icloud_export_report_grade_validation_plan")
        if isinstance(details.get("icloud_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    if icloud_report_plan.get("manifest_sha256"):
        source_refs.append(
            f"icloud_export_report_grade_validation_plan_sha256:{icloud_report_plan['manifest_sha256']}"
        )
    m365_manifest = (
        details.get("m365_export_parser_manifest")
        if isinstance(details.get("m365_export_parser_manifest"), Mapping)
        else {}
    )
    if m365_manifest.get("manifest_sha256"):
        source_refs.append(f"m365_export_parser_manifest_sha256:{m365_manifest['manifest_sha256']}")
    m365_report_plan = (
        details.get("m365_export_report_grade_validation_plan")
        if isinstance(details.get("m365_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    if m365_report_plan.get("manifest_sha256"):
        source_refs.append(
            f"m365_export_report_grade_validation_plan_sha256:{m365_report_plan['manifest_sha256']}"
        )
    archive_manifest = (
        details.get("cloud_archive_manifest")
        if isinstance(details.get("cloud_archive_manifest"), Mapping)
        else {}
    )
    if archive_manifest.get("manifest_sha256"):
        source_refs.append(f"cloud_archive_manifest_sha256:{archive_manifest['manifest_sha256']}")
    for key in ("subject", "file_name", "chat_id", "operation", "account_email", "message_id", "file_id"):
        value = optional_text(details.get(key))
        if value:
            source_refs.append(f"{key}:{value}")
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
        "cloud_provider_strategy_profile": (
            dict(details["cloud_provider_strategy_profile"])
            if isinstance(details.get("cloud_provider_strategy_profile"), Mapping)
            else {}
        ),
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
            "google_takeout_parser_manifest_hash": optional_text(google_manifest.get("manifest_sha256")),
            "google_takeout_report_grade_validation_plan_hash": optional_text(
                google_report_plan.get("manifest_sha256")
            ),
            "google_takeout_report_grade_ready_slot_count": int(google_report_plan.get("ready_slot_count") or 0),
            "google_takeout_report_grade_blocking_slot_count": int(
                google_report_plan.get("blocking_slot_count") or 0
            ),
            "google_takeout_source_row_citation_present": bool(
                isinstance(google_manifest.get("row_citation"), Mapping)
                and google_manifest.get("row_citation", {}).get("row_hash")
            ),
            "google_takeout_viewer_controls_present": bool(
                isinstance(google_manifest.get("large_data_controls"), Mapping)
                and google_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "icloud_export_parser_manifest_hash": optional_text(icloud_manifest.get("manifest_sha256")),
            "icloud_export_report_grade_validation_plan_hash": optional_text(
                icloud_report_plan.get("manifest_sha256")
            ),
            "icloud_export_report_grade_ready_slot_count": int(icloud_report_plan.get("ready_slot_count") or 0),
            "icloud_export_report_grade_blocking_slot_count": int(
                icloud_report_plan.get("blocking_slot_count") or 0
            ),
            "icloud_export_source_row_citation_present": bool(
                isinstance(icloud_manifest.get("row_citation"), Mapping)
                and icloud_manifest.get("row_citation", {}).get("row_hash")
            ),
            "icloud_export_viewer_controls_present": bool(
                isinstance(icloud_manifest.get("large_data_controls"), Mapping)
                and icloud_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "m365_export_parser_manifest_hash": optional_text(m365_manifest.get("manifest_sha256")),
            "m365_export_report_grade_validation_plan_hash": optional_text(
                m365_report_plan.get("manifest_sha256")
            ),
            "m365_export_report_grade_ready_slot_count": int(m365_report_plan.get("ready_slot_count") or 0),
            "m365_export_report_grade_blocking_slot_count": int(
                m365_report_plan.get("blocking_slot_count") or 0
            ),
            "m365_export_source_row_citation_present": bool(
                isinstance(m365_manifest.get("row_citation"), Mapping)
                and m365_manifest.get("row_citation", {}).get("row_hash")
            ),
            "m365_export_viewer_controls_present": bool(
                isinstance(m365_manifest.get("large_data_controls"), Mapping)
                and m365_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "deleted_cloud_object_recovery": False,
            "tenant_permission_graph_complete": False,
            "known_answer_cloud_corpus_required": True,
        },
        "next_internal_step": "Add provider-specific export manifests, sidecar merge validation, sharing/retention graph capture, and provider known-answer corpora.",
        "external_evidence_required": True,
    }
