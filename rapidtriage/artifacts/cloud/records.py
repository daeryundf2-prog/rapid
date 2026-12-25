"""Cloud export artifact records."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path

from ...core.models import ArtifactRecord
from .classification import cloud_family
from .constants import (
    CLOUD_PROVIDER_EXPORTS,
    EXPORT_NOT_CHECKED,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .google_takeout import GOOGLE_TAKEOUT_ROW_PIVOTS, google_takeout_review_profile
from .icloud_export import ICLOUD_EXPORT_ROW_PIVOTS, icloud_export_review_profile
from .import_manifest import build_cloud_export_import_manifest
from .m365_export import M365_EXPORT_ROW_PIVOTS, m365_export_review_profile
from .parser_manifest import build_export_parser_manifest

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
MANIFEST_ROW_FIELDS: dict[str, tuple[tuple[str, ...], str]] = {
    "google": (GOOGLE_TAKEOUT_ROW_PIVOTS, "body_sha256"),
    "apple-icloud": (ICLOUD_EXPORT_ROW_PIVOTS, "body_sha256"),
    "microsoft-365": (M365_EXPORT_ROW_PIVOTS, "message_text_sha256"),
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
            inferred_check: bool(profile.get(family_field)),
            pivot_check: bool(profile.get("primary_pivot_present")),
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
    family = cloud_family(service, artifact_type)
    export = CLOUD_PROVIDER_EXPORTS.get(family)
    if export:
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
    if export:
        pivots, body_hash_field = MANIFEST_ROW_FIELDS[family]
        manifest = build_export_parser_manifest(
            export=export,
            family_field=REVIEW_PROFILES[family][1],
            pivots=pivots,
            body_hash_field=body_hash_field,
            artifact_type=artifact_type,
            service=service,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=resolved_source_path,
            details=detail_payload,
        )
        detail_payload[f"{export}_parser_manifest"] = manifest
        detail_payload[f"{export}_parser_manifest_hash"] = manifest["manifest_sha256"]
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
            "cloud_family": family,
            "legal_limitations": [EXPORT_NOT_CHECKED],
            **detail_payload,
        },
    )
