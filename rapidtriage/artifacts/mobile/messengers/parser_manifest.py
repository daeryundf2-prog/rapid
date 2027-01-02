"""Parts every per-service messenger parser manifest shares: header, row citation and table inventory."""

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
from ..detect import service_family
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
    viewer_default: str = "conversation-grouped-virtualized-chat-review",
    cites_title: bool = False,
    covers_many_services: bool = False,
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
            **({"service_family": service_family(service)} if covers_many_services else {}),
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
                    **({"service": service} if covers_many_services else {}),
                    "database_name": optional_text(details.get("database_name")),
                },
            },
            **sections,
            "large_data_controls": {
                "raw_text_hash_only_by_default": True,
                "metadata_collapsed_by_default": True,
                "max_sqlite_tables": MAX_SQLITE_TABLES,
                "table_inventory_count": table_inventory_count,
                "table_inventory_capped": bool(details.get("tables_skipped")) or len(as_list(details.get("table_summaries"))) > MAX_SQLITE_TABLES,
                "viewer_default": viewer_default,
            },
            "commercial_blockers": commercial_blockers,
            "reporting_status": f"{slug}-review-ready-not-commercial-grade",
        }
    )


def table_inventory_by_column(
    details: Mapping[str, object], candidates_key: str, tokens: tuple[str, ...]
) -> list[dict[str, object]]:
    """Inventoried tables, with the columns whose name holds one of ``tokens`` under ``candidates_key``."""
    return [
        {
            "table": optional_text(table.get("table")),
            "row_count": table.get("row_count"),
            "message_table_candidate": bool(table.get("message_table_candidate")),
            candidates_key: [
                str(column)
                for column in (table.get("columns") or [])
                if any(token in str(column).lower() for token in tokens)
            ][:10],
            "media_column_candidates": list(table.get("media_column_candidates") or [])[:10],
        }
        for table in as_list(details.get("table_summaries"))[:MAX_SQLITE_TABLES]
    ]
