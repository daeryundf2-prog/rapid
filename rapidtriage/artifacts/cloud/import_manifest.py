"""The export import manifest: where a row stands in the provider export."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import stable_text_or_json_sha256
from .values import text_fields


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
    row_pivots = text_fields(
        details,
        (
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
        ),
    )
    manifest: dict[str, object] = {
        "manifest_version": "cloud-export-import-manifest-v1",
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
        "row_pivots": row_pivots,
    }
    manifest["manifest_sha256"] = stable_text_or_json_sha256(manifest)
    return manifest
