"""Provider profiles, acquisition strategy and the export import manifest."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import CLOUD_PROVIDER_PROFILES, FUNCTIONAL_EXPANSION_BATCH_ID
from .values import optional_text, stable_cloud_json_sha256


def build_cloud_export_import_manifest(
    *,
    artifact_type: str,
    family: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    strategy = (
        details.get("cloud_provider_strategy_profile")
        if isinstance(details.get("cloud_provider_strategy_profile"), Mapping)
        else {}
    )
    google_profile = (
        details.get("google_takeout_review_profile")
        if isinstance(details.get("google_takeout_review_profile"), Mapping)
        else {}
    )
    icloud_profile = (
        details.get("icloud_export_review_profile")
        if isinstance(details.get("icloud_export_review_profile"), Mapping)
        else {}
    )
    m365_profile = (
        details.get("m365_export_review_profile")
        if isinstance(details.get("m365_export_review_profile"), Mapping)
        else {}
    )
    collaboration_profile = (
        details.get("collaboration_message_review_profile")
        if isinstance(details.get("collaboration_message_review_profile"), Mapping)
        else {}
    )
    primary_profile = google_profile or icloud_profile or m365_profile or collaboration_profile
    row_pivots = {
        key: optional_text(details.get(key))
        for key in (
            "message_id",
            "thread_root_id",
            "thread_parent_id",
            "normalized_thread_subject",
            "reply_to_message_id",
            "channel_id",
            "file_id",
            "subject",
            "file_name",
            "permission_count",
            "sharing_link_count",
            "version_id",
            "deleted_status",
            "chat_id",
            "attachment_count",
            "reaction_count",
            "operation",
            "account_email",
            "timestamp",
            "archive_entry_name",
            "archive_message_index",
            "archive_json_row_index",
            "archive_csv_row_index",
            "csv_row_index",
        )
        if optional_text(details.get(key))
    }
    manifest: dict[str, object] = {
        "manifest_version": "cloud-export-import-manifest-v1",
        "item_number": 55,
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "artifact_type": artifact_type,
        "family": family,
        "service": service,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "source_record_id": str(source_index),
        "source_viewer_locator": {
            "viewer": "cloud-provider-export-row",
            "source_path": source_path,
            "source_index": source_index,
            "family": family,
            "service": service,
            "artifact_type": artifact_type,
            "row_pivots": row_pivots,
        },
        "provider_strategy": {
            "selected_track": optional_text(strategy.get("selected_track")),
            "provider_product_matrix": strategy.get("provider_product_matrix", []),
            "expected_source_pivots": strategy.get("expected_source_pivots", []),
            "source_scope_blockers": strategy.get("source_scope_blockers", []),
        },
        "provider_review": {
            "profile_version": optional_text(primary_profile.get("profile_version")),
            "product_or_workload_family": optional_text(
                primary_profile.get("product_family")
                or primary_profile.get("workload_family")
                or primary_profile.get("source_track")
            ),
            "present_primary_pivots": primary_profile.get("present_primary_pivots", []),
            "primary_pivot_present": bool(primary_profile.get("primary_pivot_present")),
            "review_display_mode": optional_text(primary_profile.get("review_display_mode")),
        },
        "row_pivots": row_pivots,
        "large_data_controls": {
            "raw_values_redacted_by_default": True,
            "deleted_cloud_object_recovery": False,
            "tenant_permission_graph_complete": False,
        },
        "commercial_blockers": [
            "provider-export-scope-proof-required",
            "provider-known-answer-export-required",
            "deleted-state-and-share-permission-validation-required",
            "provider-native-export-or-api-diff-required",
        ],
        "validation_status": "implemented-usable-validation-required",
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def cloud_provider_profile(family: str, service: str) -> dict[str, object]:
    profile = CLOUD_PROVIDER_PROFILES.get(family, {})
    return {
        "family": family,
        "service": service or "unknown",
        "known_profile": bool(profile),
        "service_candidates": list(profile.get("services", ())),
        "collection_modes": list(profile.get("collection_modes", ("export", "api"))),
        "known_gaps": list(profile.get("known_gaps", ("provider-schema-version-validation",))),
        "reporting_boundary": "provider-export-scoped-until-source-scope-and-retention-validated",
    }


def cloud_provider_strategy_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    tracks = {
        "google": "google-takeout-product-matrix-validation",
        "apple-icloud": "icloud-export-account-photo-file-scope-validation",
        "microsoft-365": "m365-purview-graph-ediscovery-validation",
        "collaboration-saas": "collaboration-saas-admin-export-scope-validation",
    }
    product_matrix = {
        "google": [
            "Gmail messages/MBOX or JSON exports",
            "Drive file metadata and file bytes",
            "Photos media plus JSON sidecars/EXIF",
            "My Activity products and browser/search history",
            "Location History timeline records",
        ],
        "apple-icloud": [
            "Apple ID account export",
            "iCloud Drive file inventory",
            "iCloud Photos EXIF/album/share metadata",
            "Mail/Contacts/Calendar client-export differences",
            "device/account association metadata",
        ],
        "microsoft-365": [
            "Purview/eDiscovery mail and Teams exports",
            "Graph API messages/files/audit rows",
            "OneDrive and SharePoint file metadata",
            "Teams reactions/attachments/compliance records",
            "tenant audit, retention, hold, and permission context",
        ],
        "collaboration-saas": [
            "workspace export scope",
            "threads/reactions/edits/deletes where available",
            "file sharing/version state",
            "admin audit and legal-hold scope",
        ],
    }
    expected_pivots = {
        "cloud-mail": ["message_id", "subject", "sender/recipient", "body hash", "attachment count"],
        "cloud-file": ["file_id", "file_name", "web/download URL hash", "owner", "size"],
        "cloud-message": ["chat/channel/team id", "message id", "sender", "message hash", "attachment/reaction fields"],
        "cloud-audit": ["operation", "actor", "IP address", "user agent", "object id"],
        "cloud-account": ["account email", "account name", "created timestamp", "device/account relation"],
        "cloud-location": ["timestamp", "latitude", "longitude", "accuracy", "source device"],
        "cloud-activity": ["timestamp", "title", "products", "detail rows", "source device"],
    }
    blockers = [
        "provider-export-scope-not-verified",
        "original-cloud-export-hash-not-verified",
        "provider-known-answer-corpus-not-attached",
    ]
    if family == "google":
        blockers.append("takeout-selected-products-and-sidecars-not-fully-merged")
    elif family == "apple-icloud":
        blockers.append("icloud-adp-shared-album-third-party-container-limits-not-validated")
    elif family == "microsoft-365":
        blockers.append("m365-retention-hold-permission-graph-not-validated")
    else:
        blockers.append("workspace-plan-admin-export-scope-not-validated")
    return {
        "profile_version": "cloud-provider-strategy-v1",
        "family": family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "selected_track": tracks.get(family, "generic-cloud-export-scope-validation"),
        "provider_product_matrix": product_matrix.get(family, ["provider export/API rows", "source hashes", "scope record"]),
        "expected_row_pivots": expected_pivots.get(artifact_type, ["timestamp", "source hash", "provider row id"]),
        "provider_scope_verified": bool(
            details.get("validation_checks", {}).get("provider_scope_verified")
            if isinstance(details.get("validation_checks"), Mapping)
            else False
        ),
        "message_or_object_reportable": False,
        "deleted_retention_permission_graph_complete": False,
        "trusted_provider_diff_required": True,
        "blockers": blockers,
        "required_before_report": [
            "attach original export/API manifest, selected products/scopes, account or tenant owner, and export timestamp",
            "hash and preserve the original provider archive or response set",
            "diff important rows against provider-native export/admin/eDiscovery views",
            "document deleted-state, retention/hold, sharing/permission, sidecar, and timezone semantics",
        ],
    }
