"""Microsoft 365 export review profile and parser manifest."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import mapping_field, optional_text, stable_text_or_json_sha256
from .values import present_pivots, text_fields


def build_m365_export_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Microsoft 365/Teams/OneDrive/SharePoint export source manifest."""
    review_profile = mapping_field(details, "m365_export_review_profile")
    workload_family = optional_text(review_profile.get("workload_family")) or m365_workload_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_pivots = text_fields(
        details,
        (
            "message_id",
            "reply_to_message_id",
            "chat_id",
            "channel_id",
            "team_id",
            "sender",
            "attachment_count",
            "reaction_count",
            "file_id",
            "file_name",
            "owner",
            "permission_count",
            "sharing_link_count",
            "version_id",
            "deleted_status",
            "operation",
            "actor",
            "ip_address",
            "object_id",
            "timestamp",
            "url_sha256",
            "message_text_sha256",
            "archive_entry_name",
            "archive_json_row_index",
            "archive_csv_row_index",
            "csv_row_index",
        ),
    )
    row_payload = {
        "artifact_type": artifact_type,
        "service": service,
        "workload_family": workload_family,
        "source_index": source_index,
        "source_path": source_path,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_pivots": row_pivots,
        "message_text_sha256": optional_text(details.get("message_text_sha256")),
        "url_sha256": optional_text(details.get("url_sha256")),
    }
    manifest: dict[str, object] = {
        "manifest_version": "m365-export-parser-manifest-v1",
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "workload_family": workload_family,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **row_payload,
            "row_hash": stable_text_or_json_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "m365-export-workload-row",
                "source_path": source_path,
                "source_index": source_index,
                "workload_family": workload_family,
                "row_pivots": row_pivots,
            },
        },
    }
    manifest["manifest_sha256"] = stable_text_or_json_sha256(manifest)
    return manifest


def m365_export_review_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    if family != "microsoft-365":
        return {}
    workload_family = m365_workload_family(service=service, artifact_type=artifact_type, source_path=source_path)
    primary_pivots = {
        "exchange": ["message_id", "subject", "from", "to", "body_sha256"],
        "teams": [
            "chat_id",
            "channel_id",
            "team_id",
            "message_id",
            "reply_to_message_id",
            "sender",
            "attachment_count",
            "reaction_count",
            "message_text_sha256",
        ],
        "onedrive-sharepoint": [
            "file_id",
            "file_name",
            "owner",
            "url_sha256",
            "size",
            "permission_count",
            "sharing_link_count",
            "version_id",
            "deleted_status",
        ],
        "audit": ["operation", "actor", "ip_address", "user_agent", "object_id"],
        "tenant-account": ["account_email", "account_name", "timestamp"],
    }
    expected = primary_pivots.get(workload_family, ["timestamp", "source_hashes"])
    present = present_pivots(details, expected)
    source_lower = source_path.lower()
    return {
        "profile_version": "m365-export-review-v1",
        "workload_family": workload_family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "source_track": "m365-purview-graph-ediscovery-review",
        "source_path_hints": {
            "purview_or_ediscovery_path": "purview" in source_lower or "ediscovery" in source_lower,
            "teams_path": "teams" in source_lower,
            "onedrive_path": "onedrive" in source_lower,
            "sharepoint_path": "sharepoint" in source_lower,
            "exchange_path": "exchange" in source_lower or "mail" in source_lower,
            "audit_path": "audit" in source_lower,
        },
        "expected_primary_pivots": expected,
        "present_primary_pivots": present,
        "primary_pivot_present": bool(present),
        "purview_export_manifest_attached": False,
        "graph_api_scope_status": "not-validated",
        "teams_compliance_record_status": "not-validated",
        "sharepoint_permission_graph_status": "not-built",
        "retention_hold_policy_status": "not-validated",
        "deleted_or_version_history_status": "not-validated",
        "provider_native_diff_status": "not-attached",
        "review_display_mode": "m365-workload-row-with-ediscovery-retention-permission-metadata-collapsed",
    }


def m365_workload_family(*, service: str, artifact_type: str, source_path: str) -> str:
    lowered = f"{service} {artifact_type} {source_path}".lower()
    if "teams" in lowered or artifact_type == "cloud-message":
        return "teams"
    if "onedrive" in lowered or "sharepoint" in lowered or artifact_type == "cloud-file":
        return "onedrive-sharepoint"
    if "audit" in lowered or artifact_type == "cloud-audit":
        return "audit"
    if "exchange" in lowered or "mail" in lowered or artifact_type == "cloud-mail":
        return "exchange"
    if artifact_type == "cloud-account":
        return "tenant-account"
    return "m365-export"
