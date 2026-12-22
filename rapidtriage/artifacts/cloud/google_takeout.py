"""Google Takeout review profile, parser manifest and validation plan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .constants import (
    CLOUD_QC_PREP_CONTRACTS,
    CLOUD_QC_PREP_GOALS,
    GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_BLOCKERS,
    GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    PARSER_VERSION,
)
from .values import optional_text, stable_cloud_json_sha256


def build_google_takeout_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#37 Google Takeout/Gmail/Drive/Activity source manifest."""
    review_profile = (
        details.get("google_takeout_review_profile")
        if isinstance(details.get("google_takeout_review_profile"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    product_family = optional_text(review_profile.get("product_family")) or google_takeout_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_pivots = {
        key: optional_text(details.get(key))
        for key in (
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
        )
        if optional_text(details.get(key))
    }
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
        "item_number": 37,
        "batch_id": "commercial-uplift-036-040",
        "gap_id": "#37",
        "qc_prep_item_number": 43,
        "qc_prep_item_goal": CLOUD_QC_PREP_GOALS[43],
        "qc_prep_contract": dict(CLOUD_QC_PREP_CONTRACTS[43]),
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "product_family": product_family,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **row_payload,
            "row_hash": stable_cloud_json_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "google-takeout-product-row",
                "source_path": source_path,
                "source_index": source_index,
                "product_family": product_family,
                "row_pivots": row_pivots,
            },
        },
        "parser_tracks": [
            {
                "track": "gmail-drive-photos-activity-location-json-import",
                "status": "implemented",
                "reportable_as": "google-export-triage-pivot",
            },
            {
                "track": "takeout-archive-selected-products-scope-proof",
                "status": "operator-supplied-evidence-required",
                "reportable_as": "not-product-matrix-complete",
            },
            {
                "track": "sidecar-exif-sharing-retention-provider-diff",
                "status": "known-answer-and-provider-diff-required",
                "reportable_as": "not-provider-complete",
            },
        ],
        "product_review": {
            "profile_version": optional_text(review_profile.get("profile_version")),
            "expected_primary_pivots": list(review_profile.get("expected_primary_pivots") or []),
            "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "source_path_hints": dict(review_profile.get("source_path_hints") or {}),
            "sidecar_merge_status": optional_text(review_profile.get("sidecar_merge_status")),
            "timezone_semantics_status": optional_text(review_profile.get("timezone_semantics_status")),
            "provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status")),
        },
        "import_manifest_ref": {
            "manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
            "source_viewer_locator_present": isinstance(import_manifest.get("source_viewer_locator"), Mapping),
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "selected_products_manifest_attached": False,
            "original_takeout_archive_hash_verified": False,
            "provider_native_diff_attached": False,
            "sidecar_merge_validated": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "metadata_collapsed_by_default": True,
            "viewer_default": "google-product-matrix-virtualized-row-review",
            "raw_values_redacted_by_default": True,
            "row_pivot_count": len(row_pivots),
        },
        "commercial_blockers": [
            "google-takeout-selected-products-manifest-required",
            "original-takeout-archive-hash-required",
            "gmail-drive-photos-sidecar-timezone-validation-required",
            "google-provider-native-diff-required",
        ],
        "required_before_report": [
            "attach selected Takeout products, account owner, export timestamp, and original archive hash",
            "merge and validate Gmail/Drive/Photos sidecars and timezone semantics for the product family",
            "diff selected rows against Google native export/admin/API or known-answer provider output",
            "document deleted, retention, sharing, and export-scope limitations",
        ],
        "reporting_status": "google-takeout-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_google_takeout_report_grade_validation_plan(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#37 report-grade evidence slots for Google Takeout/Gmail rows."""

    review_profile = (
        details.get("google_takeout_review_profile")
        if isinstance(details.get("google_takeout_review_profile"), Mapping)
        else {}
    )
    parser_manifest = (
        details.get("google_takeout_parser_manifest")
        if isinstance(details.get("google_takeout_parser_manifest"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    thread_profile = (
        details.get("gmail_thread_profile")
        if isinstance(details.get("gmail_thread_profile"), Mapping)
        else {}
    )
    validation_checks = (
        details.get("validation_checks")
        if isinstance(details.get("validation_checks"), Mapping)
        else {}
    )
    product_family = optional_text(review_profile.get("product_family")) or google_takeout_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_citation = (
        parser_manifest.get("row_citation")
        if isinstance(parser_manifest.get("row_citation"), Mapping)
        else {}
    )
    row_pivots = row_citation.get("row_pivots") if isinstance(row_citation.get("row_pivots"), Mapping) else {}
    has_source_hash = bool(source_hashes.get("sha256"))
    has_row_citation = bool(row_citation.get("row_hash"))
    has_source_viewer = isinstance(row_citation.get("source_viewer_locator"), Mapping)
    has_product_pivot = bool(review_profile.get("primary_pivot_present") or row_pivots)
    is_gmail = product_family == "gmail"
    is_drive_or_photos = product_family in {"drive", "photos"}
    is_location_or_activity = product_family in {"location", "activity"}
    has_body_policy = bool(details.get("body_sha256") or details.get("body_preview") or details.get("subject"))
    has_location_activity_timestamp = bool(details.get("timestamp"))

    def slot(
        slot_id: str,
        status: str,
        *,
        blocking: bool,
        evidence: Mapping[str, object] | None = None,
        required_before_report: Sequence[str] | None = None,
    ) -> dict[str, object]:
        return {
            "id": slot_id,
            "status": status,
            "blocking": blocking,
            "evidence": dict(evidence or {}),
            "required_before_report": list(required_before_report or []),
        }

    slots = [
        slot(
            "source-takeout-hash-integrity",
            "complete" if has_source_hash else "missing",
            blocking=not has_source_hash,
            evidence={"source_sha256": source_hashes.get("sha256", "")},
            required_before_report=["preserve the original Takeout archive/file hash"],
        ),
        slot(
            "google-row-citation",
            "complete" if has_row_citation else "missing",
            blocking=not has_row_citation,
            evidence={
                "row_hash": optional_text(row_citation.get("row_hash")),
                "source_index": source_index,
                "artifact_type": artifact_type,
            },
            required_before_report=["cite row hash, source index, product family, and source path"],
        ),
        slot(
            "google-product-pivot-inventory",
            "complete" if has_product_pivot else "missing",
            blocking=not has_product_pivot,
            evidence={
                "product_family": product_family,
                "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
                "row_pivot_keys": sorted(str(key) for key in row_pivots.keys()),
            },
            required_before_report=["verify that product-specific pivot fields identify the row"],
        ),
        slot(
            "google-source-viewer-locator",
            "complete" if has_source_viewer else "missing",
            blocking=not has_source_viewer,
            evidence={"viewer": "google-takeout-product-row" if has_source_viewer else ""},
            required_before_report=["open the Google product-row viewer before report selection"],
        ),
        slot(
            "gmail-thread-profile",
            "complete" if is_gmail and thread_profile else ("not-applicable" if not is_gmail else "pending-validation"),
            blocking=is_gmail and not thread_profile,
            evidence={
                "thread_root_id": optional_text(details.get("thread_root_id")),
                "thread_parent_id": optional_text(details.get("thread_parent_id")),
                "normalized_thread_subject": optional_text(details.get("normalized_thread_subject")),
                "thread_profile_hash": stable_cloud_json_sha256(thread_profile) if thread_profile else "",
            },
            required_before_report=[
                "diff Gmail Message-ID, References, and In-Reply-To against native/provider export"
            ],
        ),
        slot(
            "gmail-body-hash-preview-policy",
            "complete" if is_gmail and has_body_policy else ("not-applicable" if not is_gmail else "missing"),
            blocking=is_gmail and not has_body_policy,
            evidence={
                "body_sha256": optional_text(details.get("body_sha256")),
                "subject_present": bool(details.get("subject")),
                "body_preview_present": bool(details.get("body_preview")),
            },
            required_before_report=["use body hash/preview as a review aid, not standalone mailbox proof"],
        ),
        slot(
            "drive-photos-sidecar-exif-merge",
            "pending-provider-sidecar-validate" if is_drive_or_photos else "not-applicable",
            blocking=is_drive_or_photos,
            evidence={
                "product_family": product_family,
                "sidecar_merge_status": optional_text(review_profile.get("sidecar_merge_status")),
            },
            required_before_report=["merge Drive/Photos metadata sidecars and validate EXIF/timezone semantics"],
        ),
        slot(
            "location-activity-timezone-source",
            "complete" if is_location_or_activity and has_location_activity_timestamp else (
                "not-applicable" if not is_location_or_activity else "pending-validation"
            ),
            blocking=is_location_or_activity and not has_location_activity_timestamp,
            evidence={
                "product_family": product_family,
                "timestamp": optional_text(details.get("timestamp")),
                "timezone_semantics_status": optional_text(review_profile.get("timezone_semantics_status")),
            },
            required_before_report=["document source timezone and cloud-vs-device timeline semantics"],
        ),
        slot(
            "selected-products-export-scope",
            "external-scope-manifest-required",
            blocking=True,
            evidence={
                "selected_products_manifest_attached": bool(review_profile.get("selected_products_manifest_attached")),
                "provider_scope_verified": bool(validation_checks.get("provider_scope_verified")),
            },
            required_before_report=["attach selected Takeout products, account owner, and export timestamp"],
        ),
        slot(
            "original-takeout-archive-completeness",
            "external-archive-proof-required",
            blocking=True,
            evidence={
                "archive_entry_name": optional_text(details.get("archive_entry_name")),
                "archive_embedded_row": bool(validation_checks.get("archive_embedded_row")),
                "original_archive_hash_verified": bool(review_profile.get("original_takeout_archive_hash_verified")),
            },
            required_before_report=["prove split archive completeness, password state, and original archive SHA256"],
        ),
        slot(
            "provider-native-row-diff",
            "pending-cross-tool-validate",
            blocking=True,
            evidence={"provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status"))},
            required_before_report=["diff selected rows against Google Takeout index/admin/API/native output"],
        ),
        slot(
            "duplicate-thread-timezone-corpus",
            "external-corpus-required",
            blocking=True,
            evidence={"product_family": product_family},
            required_before_report=["validate duplicate suppression, Gmail threading, and timezone semantics on known-answer exports"],
        ),
        slot(
            "deleted-retention-sharing-semantics",
            "external-provider-policy-required",
            blocking=True,
            evidence={
                "deleted_or_retention_state_status": optional_text(
                    review_profile.get("deleted_or_retention_state_status")
                )
            },
            required_before_report=["document deleted-state, retention, sharing, and export-scope limitations"],
        ),
        slot(
            "provider-schema-version-tracking",
            "external-schema-matrix-required",
            blocking=True,
            evidence={"parser_version": PARSER_VERSION, "source_format": optional_text(details.get("source_format"))},
            required_before_report=["track Google product schema versions and parser compatibility for the export date"],
        ),
        slot(
            "independent-google-export-review",
            "independent-review-required",
            blocking=True,
            evidence={"gap_id": "#37"},
            required_before_report=["attach independent reviewer signoff before commercial/report-grade wording"],
        ),
    ]
    ready_slot_count = sum(1 for item in slots if item["status"] == "complete")
    blocking_slot_count = sum(1 for item in slots if item["blocking"])
    plan: dict[str, object] = {
        "profile_version": GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 37,
        "gap_id": "#37",
        "batch_id": "commercial-uplift-036-040",
        "qc_prep_item_number": 43,
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "product_family": product_family,
        "source_format": optional_text(details.get("source_format")),
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "cloud_export_import_manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
        "google_takeout_parser_manifest_sha256": optional_text(parser_manifest.get("manifest_sha256")),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_commands": [
            "source-google-takeout-manifest",
            "google-provider-native-export-or-api-diff",
            "google-takeout-known-answer-run",
            "google-product-sidecar-timezone-validation",
            "independent-google-export-review",
        ],
        "evidence_slots": slots,
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "blockers": list(GOOGLE_TAKEOUT_REPORT_GRADE_VALIDATION_BLOCKERS),
        "required_before_report": [
            "attach selected products/export-scope manifest and original archive hash/completeness proof",
            "diff high-value Gmail/Drive/Photos/Activity/Location rows against Google native/provider/API evidence",
            "validate Gmail threading, duplicate suppression, timezone semantics, sidecars, deleted/retention/sharing state, and schema versions",
            "attach independent review before commercial-grade or testimony-grade claims",
        ],
    }
    plan["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan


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
    present = [pivot for pivot in expected if optional_text(details.get(pivot)) or details.get(pivot) not in (None, "", [])]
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
        "required_before_report": [
            "attach Google Takeout archive manifest, selected products, account owner, export time, and original archive hash",
            "merge product sidecars such as Drive/Photos metadata JSON before file/photo conclusions",
            "validate Gmail threading, Drive sharing, My Activity product semantics, and Location timezone/source fields with known-answer exports",
            "diff important rows against Google native export/admin/API evidence before report-grade claims",
        ],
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
