"""Signal review profiles."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..._shared import optional_text
from ..helpers import SIGNAL_MEDIA_CLASSES, classify_media, first_value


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
        "attachment_class": classify_media(media_reference, attachment_name, SIGNAL_MEDIA_CLASSES),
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
        }
    }
