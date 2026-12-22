"""Evidence references and controls read back from the manifests attached to a cloud row."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import mapping_field, optional_text
from .constants import CLOUD_MANIFEST_REFS


def cloud_manifest_refs(details: Mapping[str, object]) -> list[str]:
    """``<label>:<sha256>`` of every manifest and validation plan present in ``details``."""
    refs: list[str] = []
    for field, label in CLOUD_MANIFEST_REFS:
        manifest_sha256 = mapping_field(details, field).get("manifest_sha256")
        if manifest_sha256:
            refs.append(f"{label}:{manifest_sha256}")
    return refs


def provider_export_controls(details: Mapping[str, object], export: str) -> dict[str, object]:
    """Hashes, slot counts and row citation state of one provider's parser manifest and validation plan."""
    manifest = mapping_field(details, f"{export}_parser_manifest")
    plan = mapping_field(details, f"{export}_report_grade_validation_plan")
    return {
        f"{export}_parser_manifest_hash": optional_text(manifest.get("manifest_sha256")),
        f"{export}_report_grade_validation_plan_hash": optional_text(plan.get("manifest_sha256")),
        f"{export}_report_grade_ready_slot_count": int(plan.get("ready_slot_count") or 0),
        f"{export}_report_grade_blocking_slot_count": int(plan.get("blocking_slot_count") or 0),
        f"{export}_source_row_citation_present": bool(mapping_field(manifest, "row_citation").get("row_hash")),
    }


def review_viewer_controls_present(details: Mapping[str, object], export: str) -> bool:
    manifest = mapping_field(details, f"{export}_parser_manifest")
    return bool(mapping_field(manifest, "large_data_controls").get("viewer_default"))
