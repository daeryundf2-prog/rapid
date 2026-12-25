"""Parser manifest of one Google Takeout, iCloud or Microsoft 365 export row."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .._shared import optional_text, stable_text_or_json_sha256
from .values import text_fields


def build_export_parser_manifest(
    *,
    export: str,
    family_field: str,
    pivots: Sequence[str],
    body_hash_field: str,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Manifest of a row whose ``{export}_review_profile`` is already in ``details``; ``family_field`` names its family."""
    slug = export.replace("_", "-")
    family = {family_field: details[f"{export}_review_profile"][family_field]}
    source_sha256 = source_hashes.get("sha256", "")
    row_pivots = text_fields(details, pivots)
    row_payload = {
        "artifact_type": artifact_type,
        "service": service,
        **family,
        "source_index": source_index,
        "source_path": source_path,
        "source_sha256": source_sha256,
        "row_pivots": row_pivots,
        body_hash_field: optional_text(details.get(body_hash_field)),
        "url_sha256": optional_text(details.get("url_sha256")),
    }
    manifest: dict[str, object] = {
        "manifest_version": f"{slug}-parser-manifest-v1",
        "artifact_type": artifact_type,
        "service": service or "unknown",
        **family,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_sha256,
        "row_citation": {
            **row_payload,
            "row_hash": stable_text_or_json_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": f"{slug}-{family_field.removesuffix('_family')}-row",
                "source_path": source_path,
                "source_index": source_index,
                **family,
                "row_pivots": row_pivots,
            },
        },
    }
    manifest["manifest_sha256"] = stable_text_or_json_sha256(manifest)
    return manifest
