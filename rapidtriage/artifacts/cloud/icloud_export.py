"""iCloud export review profile and parser manifest."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import mapping_field, optional_text, stable_text_or_json_sha256
from .values import present_pivots, text_fields


def build_icloud_export_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Apple/iCloud export source manifest."""
    review_profile = mapping_field(details, "icloud_export_review_profile")
    product_family = optional_text(review_profile.get("product_family")) or icloud_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_pivots = text_fields(
        details,
        (
            "account_email",
            "account_name",
            "file_id",
            "file_name",
            "message_id",
            "subject",
            "timestamp",
            "mime_type",
            "owner",
            "url_sha256",
            "archive_entry_name",
            "archive_json_row_index",
            "archive_csv_row_index",
            "csv_row_index",
        ),
    )
    row_payload = {
        "artifact_type": artifact_type,
        "service": service,
        "product_family": product_family,
        "source_index": source_index,
        "source_path": source_path,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_pivots": row_pivots,
        "body_sha256": optional_text(details.get("body_sha256")),
        "url_sha256": optional_text(details.get("url_sha256")),
    }
    manifest: dict[str, object] = {
        "manifest_version": "icloud-export-parser-manifest-v1",
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "product_family": product_family,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **row_payload,
            "row_hash": stable_text_or_json_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "icloud-export-product-row",
                "source_path": source_path,
                "source_index": source_index,
                "product_family": product_family,
                "row_pivots": row_pivots,
            },
        },
    }
    manifest["manifest_sha256"] = stable_text_or_json_sha256(manifest)
    return manifest


def icloud_export_review_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    if family != "apple-icloud":
        return {}
    product_family = icloud_product_family(service=service, artifact_type=artifact_type, source_path=source_path)
    primary_pivots = {
        "account": ["account_email", "account_name", "timestamp"],
        "icloud-drive": ["file_id", "file_name", "mime_type", "owner", "url_sha256", "size"],
        "icloud-photos": ["file_id", "file_name", "mime_type", "timestamp", "url_sha256"],
        "icloud-mail": ["message_id", "subject", "from", "to", "body_sha256"],
        "device-association": ["account_email", "timestamp"],
    }
    expected = primary_pivots.get(product_family, ["timestamp", "source_hashes"])
    present = present_pivots(details, expected)
    source_lower = source_path.lower()
    return {
        "profile_version": "icloud-export-review-v1",
        "product_family": product_family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "source_track": "icloud-export-account-photo-file-scope-review",
        "source_path_hints": {
            "apple_export_path": "apple" in source_lower,
            "icloud_path": "icloud" in source_lower,
            "photos_path": "photo" in source_lower,
            "drive_path": "drive" in source_lower,
            "mail_path": "mail" in source_lower,
        },
        "expected_primary_pivots": expected,
        "present_primary_pivots": present,
        "primary_pivot_present": bool(present),
        "advanced_data_protection_status": "not-validated",
        "shared_album_semantics_status": "not-validated",
        "photo_sidecar_exif_merge_status": "not-performed",
        "third_party_container_visibility_status": "not-validated",
        "original_export_hash_verified": False,
        "provider_native_diff_status": "not-attached",
        "review_display_mode": "icloud-product-row-with-scope-adp-sidecar-metadata-collapsed",
    }


def icloud_product_family(*, service: str, artifact_type: str, source_path: str) -> str:
    lowered = f"{service} {artifact_type} {source_path}".lower()
    if "photo" in lowered:
        return "icloud-photos"
    if "drive" in lowered or artifact_type == "cloud-file":
        return "icloud-drive"
    if "mail" in lowered or artifact_type == "cloud-mail":
        return "icloud-mail"
    if "device" in lowered:
        return "device-association"
    if artifact_type == "cloud-account":
        return "account"
    return "icloud-export"
