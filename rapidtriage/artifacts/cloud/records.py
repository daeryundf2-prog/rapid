"""Cloud export artifact records."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ...core.models import ArtifactRecord
from .accuracy import cloud_core_accuracy_gates
from .constants import CLOUD_NATIVE_CAPABILITIES, PARSER_VERSION, PROVIDER_NAME
from .google_takeout import (
    build_google_takeout_parser_manifest,
    build_google_takeout_report_grade_validation_plan,
    google_takeout_review_profile,
)
from .icloud_export import (
    build_icloud_export_parser_manifest,
    build_icloud_export_report_grade_validation_plan,
    icloud_export_review_profile,
)
from .m365_export import (
    build_m365_export_parser_manifest,
    build_m365_export_report_grade_validation_plan,
    m365_export_review_profile,
)
from .provider_strategy import (
    build_cloud_export_import_manifest,
    cloud_provider_profile,
    cloud_provider_strategy_profile,
)
from .review import (
    cloud_analyst_review_profile,
    cloud_forensic_review,
    cloud_gap_ids,
    cloud_issue_matrix,
    cloud_report_grade_assessment,
    cloud_validation_matrix,
)
from .uplift import cloud_commercial_uplift_evidence


def build_record(
    path: Path,
    *,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> ArtifactRecord:
    resolved_source_path = str(path.resolve())
    detail_payload = dict(details)
    service = str(detail_payload.get("service") or "")
    gap_ids, family = cloud_gap_ids(service, artifact_type)
    detail_payload.setdefault(
        "cloud_provider_strategy_profile",
        cloud_provider_strategy_profile(
            family=family,
            service=service,
            artifact_type=artifact_type,
            details=detail_payload,
        ),
    )
    google_review_profile = google_takeout_review_profile(
        family=family,
        service=service,
        artifact_type=artifact_type,
        source_path=resolved_source_path,
        details=detail_payload,
    )
    if google_review_profile:
        detail_payload["google_takeout_review_profile"] = google_review_profile
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "google_takeout_review_profile_emitted": True,
                "google_takeout_product_inferred": bool(google_review_profile.get("product_family")),
                "google_takeout_row_pivot_present": bool(google_review_profile.get("primary_pivot_present")),
            }
        )
        detail_payload["validation_checks"] = checks
    icloud_review_profile = icloud_export_review_profile(
        family=family,
        service=service,
        artifact_type=artifact_type,
        source_path=resolved_source_path,
        details=detail_payload,
    )
    if icloud_review_profile:
        detail_payload["icloud_export_review_profile"] = icloud_review_profile
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "icloud_export_review_profile_emitted": True,
                "icloud_product_inferred": bool(icloud_review_profile.get("product_family")),
                "icloud_row_pivot_present": bool(icloud_review_profile.get("primary_pivot_present")),
            }
        )
        detail_payload["validation_checks"] = checks
    m365_review_profile = m365_export_review_profile(
        family=family,
        service=service,
        artifact_type=artifact_type,
        source_path=resolved_source_path,
        details=detail_payload,
    )
    if m365_review_profile:
        detail_payload["m365_export_review_profile"] = m365_review_profile
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "m365_export_review_profile_emitted": True,
                "m365_workload_inferred": bool(m365_review_profile.get("workload_family")),
                "m365_row_pivot_present": bool(m365_review_profile.get("primary_pivot_present")),
            }
        )
        detail_payload["validation_checks"] = checks
    detail_payload["cloud_export_import_manifest"] = build_cloud_export_import_manifest(
        artifact_type=artifact_type,
        family=family,
        service=service,
        source_index=source_index,
        source_hashes=source_hashes,
        source_path=resolved_source_path,
        details=detail_payload,
    )
    detail_payload["cloud_export_import_manifest_hash"] = detail_payload["cloud_export_import_manifest"]["manifest_sha256"]
    if family == "google":
        detail_payload["google_takeout_parser_manifest"] = build_google_takeout_parser_manifest(
            artifact_type=artifact_type,
            service=service,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=resolved_source_path,
            details=detail_payload,
        )
        detail_payload["google_takeout_parser_manifest_hash"] = detail_payload["google_takeout_parser_manifest"][
            "manifest_sha256"
        ]
        detail_payload["google_takeout_report_grade_validation_plan"] = (
            build_google_takeout_report_grade_validation_plan(
                artifact_type=artifact_type,
                service=service,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=resolved_source_path,
                details=detail_payload,
            )
        )
        detail_payload["google_takeout_report_grade_validation_plan_hash"] = detail_payload[
            "google_takeout_report_grade_validation_plan"
        ]["manifest_sha256"]
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "google_takeout_report_grade_validation_plan_emitted": True,
                "google_takeout_report_grade_ready_slots": detail_payload[
                    "google_takeout_report_grade_validation_plan"
                ].get("ready_slot_count", 0),
            }
        )
        detail_payload["validation_checks"] = checks
    if family == "apple-icloud":
        detail_payload["icloud_export_parser_manifest"] = build_icloud_export_parser_manifest(
            artifact_type=artifact_type,
            service=service,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=resolved_source_path,
            details=detail_payload,
        )
        detail_payload["icloud_export_parser_manifest_hash"] = detail_payload["icloud_export_parser_manifest"][
            "manifest_sha256"
        ]
        detail_payload["icloud_export_report_grade_validation_plan"] = (
            build_icloud_export_report_grade_validation_plan(
                artifact_type=artifact_type,
                service=service,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=resolved_source_path,
                details=detail_payload,
            )
        )
        detail_payload["icloud_export_report_grade_validation_plan_hash"] = detail_payload[
            "icloud_export_report_grade_validation_plan"
        ]["manifest_sha256"]
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "icloud_export_report_grade_validation_plan_emitted": True,
                "icloud_export_report_grade_ready_slots": detail_payload[
                    "icloud_export_report_grade_validation_plan"
                ].get("ready_slot_count", 0),
            }
        )
        detail_payload["validation_checks"] = checks
    if family == "microsoft-365":
        detail_payload["m365_export_parser_manifest"] = build_m365_export_parser_manifest(
            artifact_type=artifact_type,
            service=service,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=resolved_source_path,
            details=detail_payload,
        )
        detail_payload["m365_export_parser_manifest_hash"] = detail_payload["m365_export_parser_manifest"][
            "manifest_sha256"
        ]
        detail_payload["m365_export_report_grade_validation_plan"] = (
            build_m365_export_report_grade_validation_plan(
                artifact_type=artifact_type,
                service=service,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=resolved_source_path,
                details=detail_payload,
            )
        )
        detail_payload["m365_export_report_grade_validation_plan_hash"] = detail_payload[
            "m365_export_report_grade_validation_plan"
        ]["manifest_sha256"]
        checks = dict(detail_payload.get("validation_checks") or {})
        checks.update(
            {
                "m365_export_report_grade_validation_plan_emitted": True,
                "m365_export_report_grade_ready_slots": detail_payload[
                    "m365_export_report_grade_validation_plan"
                ].get("ready_slot_count", 0),
            }
        )
        detail_payload["validation_checks"] = checks
    validation_checks = detail_payload.get("validation_checks")
    if not isinstance(validation_checks, Mapping):
        validation_checks = {}
    report_grade = cloud_report_grade_assessment(gap_ids, family, service)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=resolved_source_path,
        supported=True,
        details={
            "parser": "cloud-export",
            "parser_version": PARSER_VERSION,
            "source_path": resolved_source_path,
            "source_format": str(detail_payload.get("source_format") or ("zip" if artifact_type == "cloud-export-archive" else "json")),
            "source_index": source_index,
            "source_hashes": dict(source_hashes),
            "commercial_grade_ready": False,
            "commercial_gap_ids": gap_ids,
            "cloud_family": family,
            "cloud_validation_matrix": cloud_validation_matrix(validation_checks),
            "cloud_report_grade_assessment": report_grade,
            "commercial_uplift_evidence": cloud_commercial_uplift_evidence(
                gap_ids=gap_ids,
                family=family,
                service=service,
                artifact_type=artifact_type,
                source_index=source_index,
                source_hashes=source_hashes,
                validation_checks=validation_checks,
                issue_matrix=cloud_issue_matrix(family, artifact_type),
                report_grade=report_grade,
                details=detail_payload,
                source_path=resolved_source_path,
            ),
            "cloud_native_capabilities": dict(CLOUD_NATIVE_CAPABILITIES),
            "cloud_provider_profile": cloud_provider_profile(family, service),
            "cloud_issue_matrix": cloud_issue_matrix(family, artifact_type),
            "core_accuracy_gates": cloud_core_accuracy_gates(
                gap_ids=gap_ids,
                family=family,
                service=service,
                artifact_type=artifact_type,
                source_hashes=source_hashes,
                details=detail_payload,
                source_index=source_index,
                source_path=resolved_source_path,
            ),
            "forensic_review": cloud_forensic_review(
                gap_ids=gap_ids,
                family=family,
                service=service,
                artifact_type=artifact_type,
                report_grade=report_grade,
                details=detail_payload,
            ),
            "cloud_analyst_review_profile": cloud_analyst_review_profile(
                gap_ids=gap_ids,
                family=family,
                service=service,
                artifact_type=artifact_type,
                source_index=source_index,
                source_hashes=source_hashes,
                source_path=resolved_source_path,
                report_grade=report_grade,
                details=detail_payload,
            ),
            **detail_payload,
        },
    )
