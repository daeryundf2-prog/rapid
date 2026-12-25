"""Telegram review profiles."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..._shared import optional_text
from ..helpers import TELEGRAM_MEDIA_CLASSES, classify_media, first_value


def telegram_message_review_profile(
    *,
    service: str,
    row: Mapping[str, object],
    app_version: str,
    text: str,
    media_reference: str,
    reaction: str,
    deleted_state: str,
) -> dict[str, object]:
    if service != "Telegram":
        return {}
    account_id = optional_text(first_value(row, ("accountid", "userid", "user_id", "ownerid", "profileid")))
    dialog_id = optional_text(first_value(row, ("dialogid", "chatid", "conversationid", "peerid", "channelid", "threadid")))
    author = optional_text(first_value(row, ("author", "sender", "from", "username")))
    attachment_name = optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename")))
    edit_state = optional_text(first_value(row, ("edited", "editedat", "updated", "editdate")))
    secret_state = optional_text(first_value(row, ("secretchat", "issecret", "ttl", "selfdestruct", "ephemeral")))
    source_hint = optional_text(first_value(row, ("sourcefile", "database", "exportpath", "cachepath", "path")))
    return {
        "profile_version": "telegram-message-review-v1",
        "source_track": "telegram-export-cache-account-attribution",
        "app_version": app_version or "unknown",
        "message_text_present": bool(text),
        "message_text_sha256_present": bool(text),
        "account_or_dialog_attribution_present": bool(account_id or dialog_id or author),
        "account_id_present": bool(account_id),
        "dialog_id_present": bool(dialog_id),
        "author_present": bool(author),
        "media_cache_metadata_present": bool(media_reference or attachment_name),
        "media_class": classify_media(media_reference, attachment_name, TELEGRAM_MEDIA_CLASSES),
        "media_local_bytes_verified": False,
        "reaction_present": bool(reaction),
        "edited_state_present": bool(edit_state),
        "deleted_state_present": bool(deleted_state),
        "secret_or_ephemeral_hint_present": bool(secret_state),
        "source_hint_present": bool(source_hint),
        "local_store_decryption_status": "not-performed",
        "cache_recovery_status": "metadata-only-not-recovered",
        "secret_chat_reportability": "not-reportable-without-known-answer-validation",
        "review_display_mode": "chat-bubble-row-with-account-cache-metadata-collapsed",
        "validation_status": "triage-ready-known-answer-required",
    }


def telegram_database_review_payload(service: str, table_summaries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    if service != "Telegram":
        return {}
    table_names = [optional_text(summary.get("table")) for summary in table_summaries]
    message_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if summary.get("message_table_candidate")
        or optional_text(summary.get("table")).lower() in {"messages", "message", "dialogs", "chats"}
    ]
    account_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(token in str(column).lower() for column in summary.get("columns", []) or [] for token in ("user", "peer", "account", "dialog"))
    ]
    media_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(column for column in summary.get("media_column_candidates", []) or [])
        or optional_text(summary.get("table")).lower() in {"media", "media_v2", "files", "cache"}
    ]
    return {
        "telegram_database_review_profile": {
            "profile_version": "telegram-database-review-v1",
            "table_count": len(table_summaries),
            "message_table_candidates": [name for name in message_tables if name][:25],
            "account_or_peer_table_candidates": [name for name in account_tables if name][:25],
            "media_cache_table_candidates": [name for name in media_tables if name][:25],
            "dialog_shape_present": any(name.lower() in {"dialogs", "chats"} for name in table_names),
            "media_cache_shape_present": bool(media_tables),
            "read_policy": "schema-row-counts-only-no-secret-values",
            "local_store_decryption_status": "not-performed",
            "secret_chat_semantics_status": "not-validated",
            "cache_recovery_status": "metadata-only",
            "native_decode_status": "inventory-only",
        }
    }
