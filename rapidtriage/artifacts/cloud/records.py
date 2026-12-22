"""Cloud export artifact records."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path

from ...core.models import ArtifactRecord
from .._shared import mapping_field
from .accuracy import cloud_core_accuracy_gates
from .constants import (
    CLOUD_NATIVE_CAPABILITIES,
    CLOUD_PROVIDER_EXPORTS,
    PARSER_VERSION,
    PROVIDER_NAME,
)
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

REVIEW_PROFILES: dict[str, tuple[Callable[..., dict[str, object]], str, str, str]] = {
    "google": (
        google_takeout_review_profile,
        "product_family",
        "google_takeout_product_inferred",
        "google_takeout_row_pivot_present",
    ),
    "apple-icloud": (
        icloud_export_review_profile,
        "product_family",
        "icloud_product_inferred",
        "icloud_row_pivot_present",
    ),
    "microsoft-365": (
        m365_export_review_profile,
        "workload_family",
        "m365_workload_inferred",
        "m365_row_pivot_present",
    ),
}
PLAN_BUILDERS: dict[str, tuple[Callable[..., dict[str, object]], Callable[..., dict[str, object]]]] = {
    "google": (build_google_takeout_parser_manifest, build_google_takeout_report_grade_validation_plan),
    "apple-icloud": (build_icloud_export_parser_manifest, build_icloud_export_report_grade_validation_plan),
    "microsoft-365": (build_m365_export_parser_manifest, build_m365_export_report_grade_validation_plan),
}


def merge_validation_checks(details: dict[str, object], checks: Mapping[str, object]) -> None:
    merged = dict(details.get("validation_checks") or {})
    merged.update(checks)
    details["validation_checks"] = merged


def attach_provider_review_profile(
    details: dict[str, object],
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_path: str,
) -> None:
    """Add the review profile of the row's provider family and its validation checks."""
    build_profile, family_field, inferred_check, pivot_check = REVIEW_PROFILES[family]
    profile_field = f"{CLOUD_PROVIDER_EXPORTS[family]}_review_profile"
    profile = build_profile(
        family=family,
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
        details=details,
    )
    details[profile_field] = profile
    merge_validation_checks(
        details,
        {
            f"{profile_field}_emitted": True,
            inferred_check: bool(profile.get(family_field)),
            pivot_check: bool(profile.get("primary_pivot_present")),
        },
    )


def attach_provider_validation_plan(
    details: dict[str, object],
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
) -> None:
    """Add the parser manifest and report-grade validation plan of the row's provider family."""
    export = CLOUD_PROVIDER_EXPORTS[family]
    build_manifest, build_plan = PLAN_BUILDERS[family]
    manifest = build_manifest(
        artifact_type=artifact_type,
        service=service,
        source_index=source_index,
        source_hashes=source_hashes,
        source_path=source_path,
        details=details,
    )
    details[f"{export}_parser_manifest"] = manifest
    details[f"{export}_parser_manifest_hash"] = manifest["manifest_sha256"]
    plan = build_plan(
        artifact_type=artifact_type,
        service=service,
        source_index=source_index,
        source_hashes=source_hashes,
        source_path=source_path,
        details=details,
    )
    details[f"{export}_report_grade_validation_plan"] = plan
    details[f"{export}_report_grade_validation_plan_hash"] = plan["manifest_sha256"]
    merge_validation_checks(
        details,
        {
            f"{export}_report_grade_validation_plan_emitted": True,
            f"{export}_report_grade_ready_slots": plan.get("ready_slot_count", 0),
        },
    )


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
    if family in CLOUD_PROVIDER_EXPORTS:
        attach_provider_review_profile(
            detail_payload,
            family=family,
            service=service,
            artifact_type=artifact_type,
            source_path=resolved_source_path,
        )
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
    if family in CLOUD_PROVIDER_EXPORTS:
        attach_provider_validation_plan(
            detail_payload,
            family=family,
            service=service,
            artifact_type=artifact_type,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=resolved_source_path,
        )
    validation_checks = mapping_field(detail_payload, "validation_checks")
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
            "cloud_validation_matrix": cloud_validation_matrix(validation_checks, source_hashes),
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
