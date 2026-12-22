"""Signal review profiles, parser manifest and validation plan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    MAX_SQLITE_TABLES,
    QC_PREP_CHAT_APP_CONTRACTS,
    QC_PREP_CHAT_APP_GOALS,
    SIGNAL_REPORT_GRADE_BLOCKERS,
    SIGNAL_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from ..helpers import (
    classify_signal_attachment,
    first_value,
    optional_text,
    source_record_id,
    stable_mobile_sha256,
)


def signal_message_review_profile(
    *,
    service: str,
    row: Mapping[str, object],
    app_version: str,
    text: str,
    media_reference: str,
    reaction: str,
    deleted_state: str,
) -> dict[str, object]:
    if service != "Signal":
        return {}
    thread_id = optional_text(first_value(row, ("threadid", "thread_id", "conversationid", "chatid")))
    recipient_id = optional_text(first_value(row, ("recipientid", "recipient_id", "recipient", "to", "address", "uuid")))
    sender = optional_text(first_value(row, ("sender", "from", "author", "source")))
    attachment_name = optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename")))
    quoted_id = optional_text(first_value(row, ("quotedmessageid", "quoteid", "replyto", "parentmessageid")))
    read_state = optional_text(first_value(row, ("readstate", "readstatus", "deliveryreceipt", "readreceipt", "status")))
    expires = optional_text(first_value(row, ("expiresin", "expiretimer", "disappearing", "expiration", "ttl")))
    return {
        "profile_version": "signal-message-review-v1",
        "source_track": "signal-sqlcipher-authority-gated-inventory",
        "app_version": app_version or "unknown",
        "message_text_present": bool(text),
        "message_text_sha256_present": bool(text),
        "thread_or_recipient_attribution_present": bool(thread_id or recipient_id or sender),
        "thread_id_present": bool(thread_id),
        "recipient_id_present": bool(recipient_id),
        "sender_present": bool(sender),
        "attachment_metadata_present": bool(media_reference or attachment_name),
        "attachment_class": classify_signal_attachment(media_reference, attachment_name),
        "attachment_local_bytes_verified": False,
        "reaction_present": bool(reaction),
        "quoted_message_present": bool(quoted_id),
        "read_or_delivery_state_present": bool(read_state),
        "deleted_state_present": bool(deleted_state),
        "disappearing_timer_present": bool(expires),
        "sqlcipher_key_authority_status": "not-attached",
        "sqlcipher_decode_status": "not-performed",
        "deleted_row_recovery_status": "not-validated",
        "review_display_mode": "chat-bubble-row-with-recipient-sqlcipher-metadata-collapsed",
        "validation_status": "triage-ready-known-answer-required",
        "required_before_report": [
            "attach lawful SQLCipher/key authority workflow before relying on Signal database contents",
            "diff this row against a trusted Signal parser/export or known-answer fixture",
            "validate thread, recipient, delivery/read, disappearing-message, quote, and deleted-state semantics",
            "verify attachment bytes/hash locally before treating attachment metadata as recovered media",
        ],
    }


def signal_database_review_payload(service: str, table_summaries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    if service != "Signal":
        return {}
    table_names = [optional_text(summary.get("table")) for summary in table_summaries]
    message_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if summary.get("message_table_candidate")
        or optional_text(summary.get("table")).lower() in {"message", "sms", "mms"}
    ]
    recipient_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if optional_text(summary.get("table")).lower() in {"recipient", "thread", "groups"}
        or any(token in str(column).lower() for column in summary.get("columns", []) or [] for token in ("recipient", "thread", "address", "uuid"))
    ]
    attachment_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if optional_text(summary.get("table")).lower() in {"attachment", "part", "mms"}
        or any(column for column in summary.get("media_column_candidates", []) or [])
    ]
    return {
        "signal_database_review_profile": {
            "profile_version": "signal-database-review-v1",
            "table_count": len(table_summaries),
            "message_table_candidates": [name for name in message_tables if name][:25],
            "recipient_thread_table_candidates": [name for name in recipient_tables if name][:25],
            "attachment_table_candidates": [name for name in attachment_tables if name][:25],
            "signal_schema_shape_present": any(name.lower() in {"message", "sms", "mms", "recipient", "thread"} for name in table_names),
            "read_policy": "schema-row-counts-only-no-secret-values",
            "sqlcipher_key_authority_status": "not-attached",
            "sqlcipher_decode_status": "not-performed",
            "disappearing_message_semantics_status": "not-validated",
            "deleted_row_recovery_status": "not-validated",
            "native_decode_status": "inventory-only",
            "required_before_report": [
                "attach lawful SQLCipher/key authority and extraction logs before decrypting Signal stores",
                "validate recipient/thread/message/attachment schema version against known-answer Signal fixtures",
                "diff table and row counts against a trusted Signal parser/export",
                "validate disappearing-message, deleted-row, and attachment locality semantics before report-grade claims",
            ],
        }
    }


def build_signal_parser_manifest(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Signal-specific review manifest for export rows and SQLCipher inventories."""
    message_profile = (
        details.get("signal_message_review_profile")
        if isinstance(details.get("signal_message_review_profile"), Mapping)
        else {}
    )
    database_profile = (
        details.get("signal_database_review_profile")
        if isinstance(details.get("signal_database_review_profile"), Mapping)
        else {}
    )
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    row_payload = {
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "service": "Signal",
        "timestamp": optional_text(details.get("timestamp")),
        "conversation_id": optional_text(details.get("conversation_id")),
        "message_id": optional_text(details.get("message_id")),
        "message_text_sha256": optional_text(details.get("message_text_sha256")),
        "media_reference_sha256": optional_text(details.get("media_reference_sha256")),
        "schema_version": optional_text(details.get("schema_version")),
        "app_version": optional_text(details.get("app_version")),
        "database_name": optional_text(details.get("database_name")),
    }
    table_inventory = [
        {
            "table": optional_text(table.get("table")) if isinstance(table, Mapping) else "",
            "row_count": table.get("row_count") if isinstance(table, Mapping) else None,
            "message_table_candidate": bool(table.get("message_table_candidate")) if isinstance(table, Mapping) else False,
            "recipient_thread_column_candidates": [
                str(column)
                for column in (table.get("columns") or [])
                if isinstance(table, Mapping)
                and any(token in str(column).lower() for token in ("recipient", "thread", "address", "uuid"))
            ][:10],
            "media_column_candidates": list(table.get("media_column_candidates") or [])[:10]
            if isinstance(table, Mapping)
            else [],
        }
        for table in table_summaries[:MAX_SQLITE_TABLES]
    ]
    manifest: dict[str, object] = {
        "manifest_version": "signal-parser-manifest-v1",
        "item_number": 34,
        "batch_id": "commercial-uplift-031-035",
        "gap_id": "#34",
        "qc_prep_item_number": 40,
        "qc_prep_item_goal": QC_PREP_CHAT_APP_GOALS[40],
        "qc_prep_contract": dict(QC_PREP_CHAT_APP_CONTRACTS[40]),
        "artifact_type": artifact_type,
        "service": "Signal",
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_record_id": source_record_id(details, source_index),
        "row_citation": {
            **row_payload,
            "row_hash": stable_mobile_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "signal-message-row" if artifact_type == "mobile-message" else "signal-sqlcipher-inventory",
                "source_path": str(source_path.resolve()),
                "source_index": source_index,
                "source_record_id": source_record_id(details, source_index),
                "database_name": optional_text(details.get("database_name")),
            },
        },
        "parser_tracks": [
            {
                "track": "authorized-export-row-normalization",
                "status": "implemented" if artifact_type == "mobile-message" else "not-applicable",
                "reportable_as": "message-row-triage-pivot",
            },
            {
                "track": "signal-sqlcipher-database-inventory",
                "status": "implemented" if artifact_type == "mobile-chat-database" else "not-applicable",
                "reportable_as": "schema-and-row-count-inventory",
            },
            {
                "track": "sqlcipher-key-authority-workflow",
                "status": "authority-gated-validation-required",
                "reportable_as": "not-sqlcipher-complete-without-key-evidence",
            },
            {
                "track": "attachment-disappearing-deleted-validation",
                "status": "known-answer-required",
                "reportable_as": "not-attachment-or-deleted-complete",
            },
        ],
        "message_review": {
            "present": bool(message_profile),
            "message_text_sha256_present": bool(message_profile.get("message_text_sha256_present")),
            "thread_or_recipient_attribution_present": bool(message_profile.get("thread_or_recipient_attribution_present")),
            "thread_id_present": bool(message_profile.get("thread_id_present")),
            "recipient_id_present": bool(message_profile.get("recipient_id_present")),
            "sender_present": bool(message_profile.get("sender_present")),
            "attachment_metadata_present": bool(message_profile.get("attachment_metadata_present")),
            "attachment_class": optional_text(message_profile.get("attachment_class")),
            "read_or_delivery_state_present": bool(message_profile.get("read_or_delivery_state_present")),
            "deleted_state_present": bool(message_profile.get("deleted_state_present")),
            "disappearing_timer_present": bool(message_profile.get("disappearing_timer_present")),
            "sqlcipher_key_authority_status": optional_text(message_profile.get("sqlcipher_key_authority_status")),
            "sqlcipher_decode_status": optional_text(message_profile.get("sqlcipher_decode_status")),
        },
        "database_review": {
            "present": bool(database_profile),
            "table_count": database_profile.get("table_count", len(table_inventory)) if isinstance(database_profile, Mapping) else len(table_inventory),
            "message_table_candidates": list(database_profile.get("message_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "recipient_thread_table_candidates": list(database_profile.get("recipient_thread_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "attachment_table_candidates": list(database_profile.get("attachment_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "signal_schema_shape_present": bool(database_profile.get("signal_schema_shape_present")) if isinstance(database_profile, Mapping) else False,
            "native_decode_status": optional_text(database_profile.get("native_decode_status"))
            if isinstance(database_profile, Mapping)
            else "not-applicable",
            "table_inventory": table_inventory,
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "service_detected": bool(validation.get("service_detected", True)),
            "thread_or_recipient_attribution_present": bool(
                message_profile.get("thread_or_recipient_attribution_present")
                or database_profile.get("recipient_thread_table_candidates")
            ),
            "sqlcipher_key_authority_attached": False,
            "sqlcipher_decode_complete": False,
            "trusted_export_or_native_db_diff_attached": False,
            "attachment_bytes_verified": False,
            "deleted_disappearing_known_answer_attached": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "raw_text_hash_only_by_default": True,
            "metadata_collapsed_by_default": True,
            "max_sqlite_tables": MAX_SQLITE_TABLES,
            "table_inventory_count": len(table_inventory),
            "table_inventory_capped": len(table_summaries) >= MAX_SQLITE_TABLES,
            "viewer_default": "conversation-grouped-virtualized-chat-review",
        },
        "commercial_blockers": [
            "signal-sqlcipher-key-authority-workflow-required",
            "trusted-signal-export-or-native-db-diff-required",
            "recipient-thread-schema-known-answer-required",
            "attachment-locality-validation-required",
            "deleted-and-disappearing-message-validation-required",
        ],
        "reporting_status": "signal-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_signal_report_grade_validation_plan(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    parser_manifest = (
        details.get("signal_parser_manifest")
        if isinstance(details.get("signal_parser_manifest"), Mapping)
        else {}
    )
    messenger_manifest = (
        details.get("messenger_export_framework_manifest")
        if isinstance(details.get("messenger_export_framework_manifest"), Mapping)
        else {}
    )
    message_profile = (
        details.get("signal_message_review_profile")
        if isinstance(details.get("signal_message_review_profile"), Mapping)
        else {}
    )
    database_profile = (
        details.get("signal_database_review_profile")
        if isinstance(details.get("signal_database_review_profile"), Mapping)
        else {}
    )
    row_citation = (
        parser_manifest.get("row_citation")
        if isinstance(parser_manifest.get("row_citation"), Mapping)
        else {}
    )
    source_locator = (
        row_citation.get("source_viewer_locator")
        if isinstance(row_citation.get("source_viewer_locator"), Mapping)
        else {}
    )
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    source_sha256 = optional_text(source_hashes.get("sha256"))
    message_hash_present = bool(optional_text(details.get("message_text_sha256")))
    thread_recipient_or_attachment_present = bool(
        message_profile.get("thread_or_recipient_attribution_present")
        or message_profile.get("thread_id_present")
        or message_profile.get("recipient_id_present")
        or message_profile.get("attachment_metadata_present")
        or optional_text(details.get("conversation_id"))
        or optional_text(details.get("sender"))
        or optional_text(details.get("media_reference_sha256"))
    )
    database_inventory_present = bool(database_profile) or bool(table_summaries)
    parser_track_present = bool(parser_manifest.get("parser_tracks"))
    evidence_slots = [
        {
            "id": "source-export-sqlcipher-row-integrity",
            "label": "Source Signal export or SQLCipher inventory row has hashable provenance",
            "status": "complete" if source_sha256 else "missing-source-hash",
            "blocking": not bool(source_sha256),
            "evidence_refs": [
                f"source_tool:{source_tool}",
                f"source_format:{source_format}",
                f"source_index:{source_index}",
                f"source_sha256:{source_sha256}",
            ],
        },
        {
            "id": "service-profile-row-citation",
            "label": "Signal service profile and source row citation are fixed",
            "status": "complete" if row_citation.get("row_hash") else "missing-row-citation",
            "blocking": not bool(row_citation.get("row_hash")),
            "evidence_refs": [
                f"signal_parser_manifest:{parser_manifest.get('manifest_sha256', '')}",
                f"row_hash:{row_citation.get('row_hash', '')}",
            ],
        },
        {
            "id": "thread-recipient-message-attachment-normalization",
            "label": "Thread, recipient, message, and attachment pivots are normalized without SQLCipher completeness claims",
            "status": "complete"
            if artifact_type == "mobile-message" and (message_hash_present or thread_recipient_or_attachment_present)
            else "not-applicable",
            "blocking": artifact_type == "mobile-message"
            and not (message_hash_present or thread_recipient_or_attachment_present),
            "evidence_refs": [
                f"artifact_type:{artifact_type}",
                f"message_text_sha256_present:{message_hash_present}",
                f"thread_recipient_or_attachment_present:{thread_recipient_or_attachment_present}",
            ],
        },
        {
            "id": "signal-database-sqlcipher-inventory-boundary",
            "label": "Signal SQLite/SQLCipher candidates are inventory-only until key authority evidence is attached",
            "status": "complete" if artifact_type == "mobile-chat-database" and database_inventory_present else "not-applicable",
            "blocking": False,
            "evidence_refs": [
                f"database_inventory_present:{database_inventory_present}",
                f"table_summary_count:{len(table_summaries)}",
            ],
        },
        {
            "id": "sqlcipher-strategy-classification",
            "label": "Export, SQLCipher inventory, key authority, attachment, and deleted/disappearing validation tracks are recorded",
            "status": "complete" if parser_track_present else "missing-parser-track",
            "blocking": not parser_track_present,
            "evidence_refs": [
                f"parser_track_count:{len(parser_manifest.get('parser_tracks') or [])}",
                f"sqlcipher_key_authority_status:{message_profile.get('sqlcipher_key_authority_status') or database_profile.get('sqlcipher_key_authority_status') or 'not-attached'}",
                f"sqlcipher_decode_status:{message_profile.get('sqlcipher_decode_status') or database_profile.get('sqlcipher_decode_status') or 'not-performed'}",
            ],
        },
        {
            "id": "hash-only-text-policy",
            "label": "Message text is represented with hash/citation controls before report selection",
            "status": "complete"
            if parser_manifest.get("large_data_controls", {}).get("raw_text_hash_only_by_default")
            else "missing-hash-only-policy",
            "blocking": not bool(parser_manifest.get("large_data_controls", {}).get("raw_text_hash_only_by_default")),
            "evidence_refs": [
                f"raw_text_hash_only_by_default:{parser_manifest.get('large_data_controls', {}).get('raw_text_hash_only_by_default', False)}",
                f"message_text_sha256_present:{message_hash_present}",
            ],
        },
        {
            "id": "source-viewer-locator",
            "label": "GUI/report can pivot back to the Signal source row or SQLCipher inventory",
            "status": "complete" if source_locator else "missing-source-viewer-locator",
            "blocking": not bool(source_locator),
            "evidence_refs": [
                f"viewer:{source_locator.get('viewer', '') if isinstance(source_locator, Mapping) else ''}",
                f"messenger_manifest:{messenger_manifest.get('manifest_sha256', '')}",
            ],
        },
        {
            "id": "trusted-signal-export-native-db-diff",
            "label": "RapidTriage Signal rows are diffed against authorized export/native SQLCipher output",
            "status": "pending-cross-tool-validate",
            "blocking": True,
            "evidence_refs": ["command:rapidtriage cross-tool-validate --backlog-item 34"],
        },
        {
            "id": "sqlcipher-key-authority-workflow",
            "label": "Signal SQLCipher key handling is authority-gated, audited, and secret-safe",
            "status": "authority-workflow-required",
            "blocking": True,
            "evidence_refs": ["required:lawful SQLCipher key authority, no raw key exposure, controlled reveal audit"],
        },
        {
            "id": "recipient-thread-schema-known-answer",
            "label": "Recipient, thread, group, message, and attachment schema semantics are known-answer validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:Signal recipient/thread/schema-version corpus"],
        },
        {
            "id": "attachment-locality-validation",
            "label": "Attachment metadata is linked to recovered local bytes and hashes before media claims",
            "status": "external-media-validation-required",
            "blocking": True,
            "evidence_refs": ["required:Signal attachment byte and locality validation"],
        },
        {
            "id": "deleted-disappearing-message-semantics",
            "label": "Deleted rows, disappearing timers, quote links, and ephemeral semantics are validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:deleted/disappearing/quote known-answer corpus"],
        },
        {
            "id": "delivery-read-state-semantics",
            "label": "Delivery, read, receipt, and device-sync status semantics are validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:Signal delivery/read receipt known-answer corpus"],
        },
        {
            "id": "independent-signal-review",
            "label": "Independent reviewer signs off on Signal scope, SQLCipher/key limits, schema version, and report wording",
            "status": "external-review-required",
            "blocking": True,
            "evidence_refs": ["required:independent Signal validation review"],
        },
    ]
    ready_slot_ids = [
        str(slot.get("id"))
        for slot in evidence_slots
        if str(slot.get("status", "")).startswith("complete")
    ]
    blocking_slot_ids = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    plan: dict[str, object] = {
        "profile_version": SIGNAL_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 34,
        "gap_id": "#34",
        "status": "report-validation-blocked",
        "commercial_grade": False,
        "artifact_goal": "Signal authorized export/SQLCipher message, recipient, thread, attachment, key authority, and deleted-state validation",
        "artifact_type": artifact_type,
        "service": "Signal",
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_sha256,
        "source_record_id": source_record_id(details, source_index),
        "app_version": optional_text(details.get("app_version")),
        "schema_version": optional_text(details.get("schema_version")),
        "database_name": optional_text(details.get("database_name")),
        "validation_commands": [
            {
                "id": "source-signal-export-sqlcipher-manifest",
                "purpose": "Freeze source export/SQLCipher inventory hashes and acquisition metadata",
                "command": "rapidtriage manifest <signal-export-or-store-folder> --output <case>/signal-source-manifest.json",
            },
            {
                "id": "signal-export-import",
                "purpose": "Recreate RapidTriage Signal normalized rows and SQLCipher inventory",
                "command": "rapidtriage artifacts <mobile-export> --kind mobile-export --output <case>/signal-mobile-export.json",
            },
            {
                "id": "trusted-signal-diff",
                "purpose": "Compare Signal message/inventory rows with authorized export or validated SQLCipher parser output",
                "command": "rapidtriage cross-tool-validate --rapid-output <case>/signal-mobile-export.json --reference-output signal=<trusted-signal-output.json> --backlog-item 34 --json",
            },
            {
                "id": "signal-sqlcipher-authority-review",
                "purpose": "Attach lawful key provenance and controlled-reveal audit evidence before SQLCipher content claims",
                "command": "rapidtriage forensic-validation-pack --case <case> --artifact signal-sqlcipher-authority --json",
            },
            {
                "id": "signal-known-answer-run",
                "purpose": "Attach schema, recipient/thread, attachment, delivery/read, deleted/disappearing known-answer evidence",
                "command": "rapidtriage commercial-readiness --validation-package <signal-known-answer.json> --limit 34 --json",
            },
        ],
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slot_ids,
        "blocking_slot_ids": blocking_slot_ids,
        "ready_slot_count": len(ready_slot_ids),
        "blocking_slot_count": len(blocking_slot_ids),
        "commercial_grade_blockers": list(SIGNAL_REPORT_GRADE_BLOCKERS),
        "report_guidance": "Use Signal rows as authorized export/SQLCipher-inventory triage until trusted diff, lawful key authority, schema/recipient corpus, attachment byte proof, deleted/disappearing validation, delivery/read semantics, and independent review are attached.",
    }
    plan["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan
