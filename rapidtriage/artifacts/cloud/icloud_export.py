"""iCloud export review profile, parser manifest and validation plan."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import (
    CLOUD_QC_PREP_CONTRACTS,
    CLOUD_QC_PREP_GOALS,
    ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS,
    ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    PARSER_VERSION,
)
from .validation_slots import external_slot, row_slot
from .values import (
    mapping_field,
    optional_text,
    present_pivots,
    stable_cloud_json_sha256,
    text_fields,
)


def build_icloud_export_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#38 Apple/iCloud export source manifest."""
    review_profile = mapping_field(details, "icloud_export_review_profile")
    import_manifest = mapping_field(details, "cloud_export_import_manifest")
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
        "item_number": 38,
        "batch_id": "commercial-uplift-036-040",
        "gap_id": "#38",
        "qc_prep_item_number": 44,
        "qc_prep_item_goal": CLOUD_QC_PREP_GOALS[44],
        "qc_prep_contract": dict(CLOUD_QC_PREP_CONTRACTS[44]),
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
                "viewer": "icloud-export-product-row",
                "source_path": source_path,
                "source_index": source_index,
                "product_family": product_family,
                "row_pivots": row_pivots,
            },
        },
        "parser_tracks": [
            {
                "track": "apple-privacy-icloud-account-drive-photos-mail-json-import",
                "status": "implemented",
                "reportable_as": "icloud-export-triage-pivot",
            },
            {
                "track": "adp-shared-album-third-party-container-scope-proof",
                "status": "operator-supplied-evidence-required",
                "reportable_as": "not-icloud-scope-complete",
            },
            {
                "track": "photo-sidecar-exif-native-provider-diff",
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
            "advanced_data_protection_status": optional_text(review_profile.get("advanced_data_protection_status")),
            "shared_album_semantics_status": optional_text(review_profile.get("shared_album_semantics_status")),
            "photo_sidecar_exif_merge_status": optional_text(review_profile.get("photo_sidecar_exif_merge_status")),
            "third_party_container_visibility_status": optional_text(
                review_profile.get("third_party_container_visibility_status")
            ),
            "provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status")),
        },
        "import_manifest_ref": {
            "manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
            "source_viewer_locator_present": isinstance(import_manifest.get("source_viewer_locator"), Mapping),
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "apple_export_scope_attached": False,
            "original_apple_export_hash_verified": False,
            "adp_shared_album_scope_validated": False,
            "photo_sidecar_exif_merge_validated": False,
            "provider_native_diff_attached": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "metadata_collapsed_by_default": True,
            "viewer_default": "icloud-product-matrix-virtualized-row-review",
            "raw_values_redacted_by_default": True,
            "row_pivot_count": len(row_pivots),
        },
        "commercial_blockers": [
            "apple-export-scope-and-account-proof-required",
            "original-apple-export-hash-required",
            "adp-shared-album-third-party-container-validation-required",
            "icloud-photo-sidecar-exif-merge-required",
            "icloud-provider-native-diff-required",
        ],
        "required_before_report": [
            "attach Apple privacy/iCloud export scope, account owner, export timestamp, and original archive hash",
            "validate Advanced Data Protection, shared albums, and third-party container visibility for the acquisition context",
            "merge and validate iCloud Photos sidecars/EXIF/album/share metadata where applicable",
            "diff selected rows against Apple/iCloud native export, iCloud web export, or provider known-answer output",
        ],
        "reporting_status": "icloud-export-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(manifest)
    return manifest


def _icloud_export_row_slots(
    *,
    product_family: str,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
    review_profile: Mapping[str, object],
    row_citation: Mapping[str, object],
) -> list[dict[str, object]]:
    """Slots answered by the Apple/iCloud row, its citation and its source hash."""
    row_pivots = mapping_field(row_citation, "row_pivots")
    has_source_hash = bool(source_hashes.get("sha256"))
    has_row_citation = bool(row_citation.get("row_hash"))
    has_source_viewer = isinstance(row_citation.get("source_viewer_locator"), Mapping)
    has_product_pivot = bool(review_profile.get("primary_pivot_present") or row_pivots)
    is_account = product_family == "account"
    is_drive_or_photo = product_family in {"icloud-drive", "icloud-photos"}
    is_photo = product_family == "icloud-photos"
    is_mail = product_family == "icloud-mail"
    has_account_identity = bool(details.get("account_email") or details.get("account_name"))
    has_file_reference = bool(details.get("file_id") or details.get("file_name") or details.get("url_sha256"))
    has_mail_reference = bool(
        details.get("message_id") or details.get("subject") or details.get("body_sha256") or details.get("body_preview")
    )
    return [
        row_slot(
            "source-apple-export-hash-integrity",
            has_source_hash,
            evidence={"source_sha256": source_hashes.get("sha256", "")},
            required_before_report=["preserve the original Apple/iCloud export or copied source hash"],
        ),
        row_slot(
            "icloud-row-citation",
            has_row_citation,
            evidence={
                "row_hash": optional_text(row_citation.get("row_hash")),
                "source_index": source_index,
                "artifact_type": artifact_type,
            },
            required_before_report=["cite row hash, source index, product family, and source path"],
        ),
        row_slot(
            "icloud-product-pivot-inventory",
            has_product_pivot,
            evidence={
                "product_family": product_family,
                "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
                "row_pivot_keys": sorted(str(key) for key in row_pivots.keys()),
            },
            required_before_report=["verify that iCloud product-specific pivot fields identify the row"],
        ),
        row_slot(
            "icloud-source-viewer-locator",
            has_source_viewer,
            evidence={"viewer": "icloud-export-product-row" if has_source_viewer else ""},
            required_before_report=["open the iCloud product-row viewer before report selection"],
        ),
        row_slot(
            "apple-account-identity-pivot",
            has_account_identity,
            applies=is_account,
            evidence={
                "account_email_present": bool(details.get("account_email")),
                "account_name_present": bool(details.get("account_name")),
            },
            required_before_report=["tie Apple ID/account rows to the legal acquisition scope and owner proof"],
        ),
        row_slot(
            "icloud-drive-photo-file-reference",
            has_file_reference,
            applies=is_drive_or_photo,
            evidence={
                "file_id": optional_text(details.get("file_id")),
                "file_name": optional_text(details.get("file_name")),
                "url_hash_present": bool(details.get("url_sha256")),
            },
            required_before_report=["verify iCloud Drive/Photos file identity and source locator before report use"],
        ),
        row_slot(
            "icloud-mail-message-policy",
            has_mail_reference,
            applies=is_mail,
            evidence={
                "message_id": optional_text(details.get("message_id")),
                "subject_present": bool(details.get("subject")),
                "body_sha256": optional_text(details.get("body_sha256")),
                "body_preview_present": bool(details.get("body_preview")),
            },
            required_before_report=["use mail hashes/previews as review aids until Apple Mail/native diff passes"],
        ),
        external_slot(
            "icloud-photo-sidecar-exif-album-share",
            "pending-provider-sidecar-validate",
            applies=is_photo,
            evidence={
                "product_family": product_family,
                "photo_sidecar_exif_merge_status": optional_text(
                    review_profile.get("photo_sidecar_exif_merge_status")
                ),
                "shared_album_semantics_status": optional_text(
                    review_profile.get("shared_album_semantics_status")
                ),
            },
            required_before_report=["merge Photos sidecars, EXIF, album/share metadata, comments, and likes"],
        ),
    ]


def _icloud_export_external_slots(
    *,
    product_family: str,
    details: Mapping[str, object],
    review_profile: Mapping[str, object],
) -> list[dict[str, object]]:
    """Slots that need Apple/iCloud evidence from outside the exported row."""
    validation_checks = mapping_field(details, "validation_checks")
    is_account = product_family == "account"
    is_device = product_family == "device-association"
    return [
        external_slot(
            "apple-export-scope-account-proof",
            "external-scope-manifest-required",
            evidence={
                "provider_scope_verified": bool(validation_checks.get("provider_scope_verified")),
                "apple_export_path_hint": bool(
                    isinstance(review_profile.get("source_path_hints"), Mapping)
                    and review_profile.get("source_path_hints", {}).get("apple_export_path")
                ),
            },
            required_before_report=["attach Apple privacy/iCloud export scope, account owner, and export timestamp"],
        ),
        external_slot(
            "original-apple-export-completeness",
            "external-archive-proof-required",
            evidence={
                "archive_entry_name": optional_text(details.get("archive_entry_name")),
                "archive_embedded_row": bool(validation_checks.get("archive_embedded_row")),
                "original_export_hash_verified": bool(review_profile.get("original_export_hash_verified")),
            },
            required_before_report=["prove original Apple export/copy completeness and SHA256 for split archives/folders"],
        ),
        external_slot(
            "adp-shared-album-third-party-container-scope",
            "external-acquisition-context-required",
            evidence={
                "advanced_data_protection_status": optional_text(
                    review_profile.get("advanced_data_protection_status")
                ),
                "shared_album_semantics_status": optional_text(
                    review_profile.get("shared_album_semantics_status")
                ),
                "third_party_container_visibility_status": optional_text(
                    review_profile.get("third_party_container_visibility_status")
                ),
            },
            required_before_report=[
                "document ADP state, shared album fidelity, and third-party iCloud container visibility"
            ],
        ),
        external_slot(
            "icloud-provider-native-row-diff",
            "pending-cross-tool-validate",
            evidence={"provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status"))},
            required_before_report=["diff selected rows against Apple privacy export, iCloud web export, or known-answer evidence"],
        ),
        external_slot(
            "icloud-device-inventory-association",
            "external-device-corpus-required",
            applies=is_account or is_device,
            evidence={"product_family": product_family},
            required_before_report=["validate device inventory/account association on known-answer Apple exports"],
        ),
        external_slot(
            "apple-provider-schema-version-tracking",
            "external-schema-matrix-required",
            evidence={"parser_version": PARSER_VERSION, "source_format": optional_text(details.get("source_format"))},
            required_before_report=["track Apple/iCloud export schema versions and parser compatibility by export date"],
        ),
        external_slot(
            "independent-icloud-export-review",
            "independent-review-required",
            evidence={"gap_id": "#38"},
            required_before_report=["attach independent reviewer signoff before commercial/report-grade wording"],
        ),
    ]


def build_icloud_export_report_grade_validation_plan(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#38 report-grade evidence slots for Apple/iCloud export rows."""

    review_profile = mapping_field(details, "icloud_export_review_profile")
    parser_manifest = mapping_field(details, "icloud_export_parser_manifest")
    import_manifest = mapping_field(details, "cloud_export_import_manifest")
    product_family = optional_text(review_profile.get("product_family")) or icloud_product_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    slots = [
        *_icloud_export_row_slots(
            product_family=product_family,
            artifact_type=artifact_type,
            source_index=source_index,
            source_hashes=source_hashes,
            details=details,
            review_profile=review_profile,
            row_citation=mapping_field(parser_manifest, "row_citation"),
        ),
        *_icloud_export_external_slots(
            product_family=product_family,
            details=details,
            review_profile=review_profile,
        ),
    ]
    ready_slot_count = sum(1 for item in slots if item["status"] == "complete")
    blocking_slot_count = sum(1 for item in slots if item["blocking"])
    plan: dict[str, object] = {
        "profile_version": ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 38,
        "gap_id": "#38",
        "batch_id": "commercial-uplift-036-040",
        "qc_prep_item_number": 44,
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "product_family": product_family,
        "source_format": optional_text(details.get("source_format")),
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "cloud_export_import_manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
        "icloud_export_parser_manifest_sha256": optional_text(parser_manifest.get("manifest_sha256")),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_commands": [
            "source-apple-export-scope-manifest",
            "apple-icloud-provider-native-export-or-web-diff",
            "icloud-known-answer-run",
            "icloud-photos-sidecar-exif-album-share-validation",
            "independent-icloud-export-review",
        ],
        "evidence_slots": slots,
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "blockers": list(ICLOUD_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS),
        "required_before_report": [
            "attach Apple privacy/iCloud export scope, account owner proof, export timestamp, and original source hash/completeness proof",
            "diff high-value account, iCloud Drive, Photos, Mail, and device rows against Apple/iCloud native/provider evidence",
            "validate ADP, shared album, EXIF/sidecar, album/share/comment/like, third-party container, and schema-version semantics",
            "attach independent review before commercial-grade or testimony-grade claims",
        ],
    }
    plan["manifest_sha256"] = stable_cloud_json_sha256(plan)
    return plan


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
        "required_before_report": [
            "attach Apple privacy export/iCloud copy scope, account owner proof, export timestamp, and original archive hash",
            "validate Advanced Data Protection and third-party iCloud container visibility for the acquisition context",
            "merge photo sidecars, EXIF, album/share metadata, comments, and likes before photo timeline conclusions",
            "diff key account/file/photo/mail rows against Apple/iCloud native export or known-answer provider evidence",
        ],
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
