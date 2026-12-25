"""Google Takeout review profile and parser manifest."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import mapping_field, optional_text, stable_text_or_json_sha256
from .values import present_pivots, text_fields


def build_google_takeout_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Google Takeout/Gmail/Drive/Activity source manifest."""
    review_profile = mapping_field(details, "google_takeout_review_profile")
    product_family = optional_text(review_profile.get("product_family")) or google_takeout_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_pivots = text_fields(
        details,
        (
            "message_id",
            "thread_root_id",
            "thread_parent_id",
            "normalized_thread_subject",
            "subject",
            "file_id",
            "file_name",
            "timestamp",
            "latitude",
            "longitude",
            "title",
            "account_email",
            "archive_entry_name",
            "archive_message_index",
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
        "manifest_version": "google-takeout-parser-manifest-v1",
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
                "viewer": "google-takeout-product-row",
                "source_path": source_path,
                "source_index": source_index,
                "product_family": product_family,
                "row_pivots": row_pivots,
            },
        },
    }
    manifest["manifest_sha256"] = stable_text_or_json_sha256(manifest)
    return manifest


def google_takeout_review_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    if family != "google":
        return {}
    product_family = google_takeout_product_family(service=service, artifact_type=artifact_type, source_path=source_path)
    primary_pivots = {
        "gmail": [
            "message_id",
            "thread_root_id",
            "normalized_thread_subject",
            "subject",
            "from",
            "to",
            "body_sha256",
            "attachment_count",
        ],
        "drive": ["file_id", "file_name", "mime_type", "owner", "url_sha256", "size"],
        "activity": ["timestamp", "title", "products"],
        "location": ["timestamp", "latitude", "longitude", "accuracy_meters", "source"],
        "photos": ["file_id", "file_name", "timestamp", "url_sha256"],
        "account": ["account_email", "account_name", "timestamp"],
    }
    expected = primary_pivots.get(product_family, ["timestamp", "source_hashes"])
    present = present_pivots(details, expected)
    source_lower = source_path.lower()
    return {
        "profile_version": "google-takeout-review-v1",
        "product_family": product_family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "source_track": "google-takeout-product-matrix-review",
        "source_path_hints": {
            "takeout_path": "takeout" in source_lower,
            "gmail_path": "mail" in source_lower or "gmail" in source_lower,
            "drive_path": "drive" in source_lower,
            "activity_path": "my activity" in source_lower,
            "location_path": "location history" in source_lower,
            "photos_path": "photos" in source_lower,
        },
        "expected_primary_pivots": expected,
        "present_primary_pivots": present,
        "primary_pivot_present": bool(present),
        "selected_products_manifest_attached": False,
        "original_takeout_archive_hash_verified": False,
        "sidecar_merge_status": "not-performed",
        "timezone_semantics_status": "not-validated",
        "deleted_or_retention_state_status": "not-validated",
        "provider_native_diff_status": "not-attached",
        "review_display_mode": "product-matrix-row-with-scope-sidecar-metadata-collapsed",
    }


def google_takeout_product_family(*, service: str, artifact_type: str, source_path: str) -> str:
    lowered = f"{service} {artifact_type} {source_path}".lower()
    if "gmail" in lowered or "mail" in lowered:
        return "gmail"
    if "drive" in lowered or artifact_type == "cloud-file":
        return "drive"
    if "photos" in lowered or "photo" in lowered:
        return "photos"
    if "activity" in lowered or artifact_type == "cloud-activity":
        return "activity"
    if "location" in lowered or artifact_type == "cloud-location":
        return "location"
    if artifact_type == "cloud-account":
        return "account"
    return "google-export"
