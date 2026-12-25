"""Header, row citation and controls of the KakaoTalk parser manifest."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ....core.report_grade import as_list
from ..._shared import optional_text
from ..constants import (
    MAX_SQLITE_TABLES,
    QC_PREP_CHAT_APP_CONTRACTS,
    QC_PREP_CHAT_APP_GOALS,
)
from ..helpers import source_record_id, stable_mobile_sha256
from ..validation_plans import seal_manifest


def service_parser_manifest(
    *,
    slug: str,
    item_number: int,
    qc_prep_item_number: int,
    service: str,
    viewer: str,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
    sections: Mapping[str, object],
    commercial_blockers: list[str],
    table_inventory_count: int,
    cites_title: bool,
) -> dict[str, object]:
    """Hashed manifest: shared header and row citation, the service's own ``sections``, then the shared controls."""
    row_payload = {
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "service": service,
        "timestamp": optional_text(details.get("timestamp")),
        "conversation_id": optional_text(details.get("conversation_id")),
        **({"conversation_title": optional_text(details.get("conversation_title"))} if cites_title else {}),
        "message_id": optional_text(details.get("message_id")),
        "message_text_sha256": optional_text(details.get("message_text_sha256")),
        "media_reference_sha256": optional_text(details.get("media_reference_sha256")),
        "schema_version": optional_text(details.get("schema_version")),
        "app_version": optional_text(details.get("app_version")),
        "database_name": optional_text(details.get("database_name")),
    }
    record_id = source_record_id(details, source_index)
    resolved_path = str(source_path.resolve())
    return seal_manifest(
        {
            "manifest_version": f"{slug}-parser-manifest-v1",
            "item_number": item_number,
            "batch_id": "commercial-uplift-031-035",
            "gap_id": f"#{item_number}",
            "qc_prep_item_number": qc_prep_item_number,
            "qc_prep_item_goal": QC_PREP_CHAT_APP_GOALS[qc_prep_item_number],
            "qc_prep_contract": dict(QC_PREP_CHAT_APP_CONTRACTS[qc_prep_item_number]),
            "artifact_type": artifact_type,
            "service": service or "unknown",
            "source_tool": source_tool,
            "source_format": source_format,
            "source_index": source_index,
            "source_path": resolved_path,
            "source_sha256": source_hashes.get("sha256", ""),
            "source_record_id": record_id,
            "row_citation": {
                **row_payload,
                "row_hash": stable_mobile_sha256(row_payload),
                "source_viewer_locator": {
                    "viewer": viewer,
                    "source_path": resolved_path,
                    "source_index": source_index,
                    "source_record_id": record_id,
                    "database_name": optional_text(details.get("database_name")),
                },
            },
            **sections,
            "large_data_controls": {
                "raw_text_hash_only_by_default": True,
                "metadata_collapsed_by_default": True,
                "max_sqlite_tables": MAX_SQLITE_TABLES,
                "table_inventory_count": table_inventory_count,
                "table_inventory_capped": len(as_list(details.get("table_summaries"))) >= MAX_SQLITE_TABLES,
                "viewer_default": "conversation-grouped-virtualized-chat-review",
            },
            "commercial_blockers": commercial_blockers,
            "reporting_status": f"{slug}-review-ready-not-commercial-grade",
        }
    )
