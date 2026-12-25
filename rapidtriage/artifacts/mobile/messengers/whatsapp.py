"""WhatsApp review profiles."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..._shared import optional_text
from ..helpers import (
    WHATSAPP_MEDIA_CLASSES,
    classify_media,
    first_value,
    is_whatsapp_jid,
    whatsapp_actor_shape,
)


def whatsapp_message_review_profile(
    *,
    service: str,
    row: Mapping[str, object],
    app_version: str,
    text: str,
    media_reference: str,
    reaction: str,
    deleted_state: str,
) -> dict[str, object]:
    if service != "WhatsApp":
        return {}
    sender = optional_text(first_value(row, ("sender", "from", "author", "remotejid", "keyremotejid")))
    recipient = optional_text(first_value(row, ("recipient", "to", "jid", "contactjid")))
    quoted_id = optional_text(first_value(row, ("quotedmessageid", "quotedrowid", "replyto", "parentmessageid")))
    read_state = optional_text(first_value(row, ("readstate", "readstatus", "status", "receipt", "ack")))
    crypt_source = optional_text(first_value(row, ("cryptversion", "backupcrypt", "backupfile", "sourcefile", "database")))
    attachment_name = optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename")))
    return {
        "profile_version": "whatsapp-message-review-v1",
        "source_track": "whatsapp-export-msgstore-crypt-validation",
        "app_version": app_version or "unknown",
        "message_text_present": bool(text),
        "message_text_sha256_present": bool(text),
        "jid_attribution_present": is_whatsapp_jid(sender) or is_whatsapp_jid(recipient),
        "sender_shape": whatsapp_actor_shape(sender),
        "recipient_shape": whatsapp_actor_shape(recipient),
        "media_metadata_present": bool(media_reference or attachment_name),
        "media_class": classify_media(media_reference, attachment_name, WHATSAPP_MEDIA_CLASSES),
        "media_local_bytes_verified": False,
        "reaction_present": bool(reaction),
        "quoted_message_present": bool(quoted_id),
        "read_state_present": bool(read_state),
        "deleted_state_present": bool(deleted_state),
        "crypt_source_present": bool(crypt_source),
        "crypt_key_authority_status": "not-attached",
        "msgstore_decode_status": "authorized-export-row-not-native-msgstore-decode",
        "deleted_row_recovery_status": "not-validated",
        "review_display_mode": "chat-bubble-row-with-media-and-crypt-metadata-collapsed",
        "validation_status": "triage-ready-known-answer-required",
    }


def whatsapp_database_review_payload(service: str, table_summaries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    if service != "WhatsApp":
        return {}
    table_names = [optional_text(summary.get("table")) for summary in table_summaries]
    message_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if summary.get("message_table_candidate") or optional_text(summary.get("table")).lower() in {"messages", "message"}
    ]
    jid_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any("jid" in str(column).lower() for column in summary.get("columns", []) or [])
        or optional_text(summary.get("table")).lower() in {"jid", "wa_contacts", "chat_list"}
    ]
    media_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(column for column in summary.get("media_column_candidates", []) or [])
    ]
    return {
        "whatsapp_database_review_profile": {
            "profile_version": "whatsapp-database-review-v1",
            "table_count": len(table_summaries),
            "message_table_candidates": [name for name in message_tables if name][:25],
            "jid_table_candidates": [name for name in jid_tables if name][:25],
            "media_table_candidates": [name for name in media_tables if name][:25],
            "msgstore_shape_present": any("message" in name.lower() for name in table_names),
            "wa_contacts_shape_present": any(name.lower() in {"wa_contacts", "jid", "chat_list"} for name in table_names),
            "read_policy": "schema-row-counts-only-no-secret-values",
            "crypt_key_authority_status": "not-attached",
            "deleted_row_recovery_status": "not-validated",
            "native_decode_status": "inventory-only",
        }
    }
