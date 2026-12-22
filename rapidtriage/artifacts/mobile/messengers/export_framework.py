"""Service-independent messenger export manifest with row and table citations."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    CHAT_APP_GAP_IDS,
    CHAT_APP_PROFILES,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_CHAT_DB_SAMPLE_ROWS,
    MAX_SQLITE_TABLES,
)
from ..detect import service_family
from ..helpers import (
    chat_app_gap_ids,
    optional_text,
    source_record_id,
    stable_mobile_sha256,
)


def build_messenger_export_framework_manifest(
    *,
    artifact_type: str,
    service: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    row_citation = messenger_row_citation(
        artifact_type=artifact_type,
        service=service,
        source_tool=source_tool,
        source_format=source_format,
        source_index=source_index,
        source_hashes=source_hashes,
        source_path=source_path,
        details=details,
    )
    raw_table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    table_citations = [
        messenger_table_citation(
            service=service,
            source_path=source_path,
            source_hashes=source_hashes,
            row=table,
            source_index=index,
        )
        for index, table in enumerate(raw_table_summaries[:MAX_SQLITE_TABLES])
        if isinstance(table, Mapping)
    ]
    supported_services = [str(profile["service"]) for profile in CHAT_APP_PROFILES]
    legacy_gap_ids = chat_app_gap_ids(service)
    manifest: dict[str, object] = {
        "manifest_version": "messenger-export-framework-manifest-v1",
        "item_number": 50,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "gap_id": "#50",
        "commercial_gap_ids": ["#50", *legacy_gap_ids],
        "artifact_type": artifact_type,
        "service": service,
        "service_family": service_family(service),
        "known_service_profile": service in CHAT_APP_GAP_IDS,
        "supported_service_count": len(supported_services),
        "supported_services": supported_services,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "schema_version": optional_text(details.get("schema_version")),
        "app_version": optional_text(details.get("app_version")),
        "conversation_id": optional_text(details.get("conversation_id")),
        "message_id": optional_text(details.get("message_id")),
        "message_text_sha256": optional_text(details.get("message_text_sha256")),
        "media_reference_sha256": optional_text(details.get("media_reference_sha256")),
        "reaction_present": bool(optional_text(details.get("reaction"))),
        "mapped_legacy_gap_ids": legacy_gap_ids,
        "row_citation": row_citation,
        "table_citations": table_citations,
        "table_summary_count": len(raw_table_summaries),
        "table_citation_count": len(table_citations),
        "large_data_controls": {
            "max_sqlite_tables": MAX_SQLITE_TABLES,
            "max_chat_db_sample_rows": MAX_CHAT_DB_SAMPLE_ROWS,
            "table_inventory_capped": len(raw_table_summaries) >= MAX_SQLITE_TABLES,
            "text_values_hash_only_by_default": True,
            "raw_values_redacted_by_default": True,
        },
        "capability_statement": {
            "authorized_export_row_normalization": True,
            "service_specific_native_database_decode": False,
            "encrypted_store_decryption": False,
            "deleted_record_recovery": False,
            "attachment_binary_recovery": False,
            "known_answer_service_corpus": False,
        },
        "review_workflow": {
            "default_view": "chat-bubble-row-with-metadata-collapsed",
            "source_viewer": "authorized-export-row-or-sqlite-table-inventory",
            "metadata_collapsed_by_default": True,
            "recommended_grouping": ["service", "conversation_id", "sender", "timestamp"],
            "required_before_report": [
                "validate the service/app/schema version with known-answer data",
                "attach a trusted service export or native database diff for reportable rows",
                "verify encrypted-store authority and deleted/ephemeral semantics before content claims",
                "resolve media references against recovered attachment bytes before reporting media content",
            ],
        },
        "validation_status": "framework-implemented-validation-required",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def messenger_row_citation(
    *,
    artifact_type: str,
    service: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    payload = {
        "artifact_type": artifact_type,
        "service": service,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_record_id": source_record_id(details, source_index),
        "timestamp": optional_text(details.get("timestamp")),
        "conversation_id": optional_text(details.get("conversation_id")),
        "conversation_title": optional_text(details.get("conversation_title")),
        "message_id": optional_text(details.get("message_id")),
        "message_text_sha256": optional_text(details.get("message_text_sha256")),
        "sender": optional_text(details.get("sender")),
        "recipient": optional_text(details.get("recipient")),
        "participant_count": messenger_participant_count(details),
        "media_reference_sha256": optional_text(details.get("media_reference_sha256")),
        "reaction": optional_text(details.get("reaction")),
        "schema_version": optional_text(details.get("schema_version")),
        "app_version": optional_text(details.get("app_version")),
    }
    return {
        **payload,
        "row_hash": stable_mobile_sha256(payload),
        "source_viewer_locator": {
            "viewer": "messenger-export-row",
            "source_path": str(source_path.resolve()),
            "source_index": source_index,
            "source_record_id": payload["source_record_id"],
            "service": service,
        },
        "validation_status": "messenger-export-row-citation",
    }


def messenger_table_citation(
    *,
    service: str,
    source_path: Path,
    source_hashes: Mapping[str, str],
    row: Mapping[str, object],
    source_index: int,
) -> dict[str, object]:
    table_name = optional_text(row.get("table") or row.get("table_name") or row.get("name"))
    payload = {
        "service": service,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_index": source_index,
        "table_name": table_name,
        "row_count": row.get("row_count"),
        "column_count": len(row.get("columns") or []) if isinstance(row.get("columns"), list) else 0,
        "columns_sample": [optional_text(column) for column in (row.get("columns") or [])[:20]]
        if isinstance(row.get("columns"), list)
        else [],
        "message_table_candidate": bool(row.get("message_table_candidate") or row.get("is_message_table")),
    }
    return {
        **payload,
        "row_hash": stable_mobile_sha256(payload),
        "source_viewer_locator": {
            "viewer": "sqlite-table-inventory",
            "source_path": str(source_path.resolve()),
            "table_name": payload["table_name"],
        },
        "validation_status": "messenger-database-table-citation",
    }


def messenger_participant_count(details: Mapping[str, object]) -> int:
    participant_count = details.get("participant_count")
    if isinstance(participant_count, int):
        return max(participant_count, 0)
    if isinstance(participant_count, str) and participant_count.strip().isdigit():
        return int(participant_count.strip())
    participants = details.get("participants")
    if isinstance(participants, Sequence) and not isinstance(participants, (str, bytes)):
        return len([item for item in participants if optional_text(item)])
    return len(
        {
            value
            for value in (optional_text(details.get("sender")), optional_text(details.get("recipient")))
            if value
        }
    )
