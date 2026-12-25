"""Review profiles for the other supported messengers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..._shared import optional_text
from ..constants import (
    EXTENDED_MESSENGER_REVIEW_SERVICES,
)
from ..helpers import (
    EXTENDED_MESSENGER_MEDIA_CLASSES,
    classify_media,
    extended_messenger_source_track,
    first_value,
)
from .service_profiles import chat_app_profile


def extended_messenger_message_review_profile(
    *,
    service: str,
    row: Mapping[str, object],
    app_version: str,
    text: str,
    media_reference: str,
    reaction: str,
    deleted_state: str,
) -> dict[str, object]:
    if service not in EXTENDED_MESSENGER_REVIEW_SERVICES:
        return {}
    thread_or_channel = optional_text(
        first_value(
            row,
            (
                "threadid",
                "thread_id",
                "conversationid",
                "chatid",
                "roomid",
                "channelid",
                "guildid",
                "groupid",
            ),
        )
    )
    account_or_actor = optional_text(
        first_value(row, ("accountid", "userid", "user_id", "sender", "from", "author", "username", "profileid"))
    )
    recipient_or_peer = optional_text(first_value(row, ("recipient", "to", "peerid", "memberid", "contactid", "target")))
    attachment_name = optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename")))
    read_state = optional_text(first_value(row, ("readstate", "readstatus", "seen", "seenat", "readat", "readtime")))
    edit_state = optional_text(first_value(row, ("edited", "editedat", "lastedited", "updated", "editdate")))
    ephemeral_state = optional_text(first_value(row, ("ephemeral", "vanish", "disappearing", "ttl", "expiresin", "story", "temporary")))
    export_hint = optional_text(first_value(row, ("sourcefile", "exportpath", "database", "path", "packagepath", "jsonfile")))
    return {
        "profile_version": "extended-messenger-message-review-v1",
        "service": service,
        "source_track": extended_messenger_source_track(service),
        "app_version": app_version or "unknown",
        "message_text_present": bool(text),
        "message_text_sha256_present": bool(text),
        "service_attribution_present": bool(service),
        "thread_or_channel_attribution_present": bool(thread_or_channel),
        "account_or_actor_attribution_present": bool(account_or_actor),
        "recipient_or_peer_attribution_present": bool(recipient_or_peer),
        "attachment_metadata_present": bool(media_reference or attachment_name),
        "attachment_class": classify_media(media_reference, attachment_name, EXTENDED_MESSENGER_MEDIA_CLASSES),
        "attachment_local_bytes_verified": False,
        "reaction_present": bool(reaction),
        "read_state_present": bool(read_state),
        "edited_state_present": bool(edit_state),
        "deleted_state_present": bool(deleted_state),
        "ephemeral_or_vanish_hint_present": bool(ephemeral_state),
        "export_or_package_source_hint_present": bool(export_hint),
        "native_decode_status": "not-performed",
        "deleted_or_ephemeral_semantics_status": "not-validated",
        "review_display_mode": "chat-bubble-row-with-service-specific-metadata-collapsed",
        "validation_status": "triage-ready-known-answer-required",
    }


def extended_messenger_database_review_payload(service: str, table_summaries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    if service not in EXTENDED_MESSENGER_REVIEW_SERVICES:
        return {}
    profile = chat_app_profile(service) or {}
    message_table_names = {str(item).lower() for item in profile.get("message_tables", ())}
    message_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if summary.get("message_table_candidate") or optional_text(summary.get("table")).lower() in message_table_names
    ]
    actor_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(
            token in str(column).lower()
            for column in summary.get("columns", []) or []
            for token in ("user", "member", "contact", "author", "sender", "recipient", "channel", "thread", "room")
        )
    ]
    attachment_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(column for column in summary.get("media_column_candidates", []) or [])
        or optional_text(summary.get("table")).lower() in {"attachments", "attachment", "media", "files", "appmessage"}
    ]
    state_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(
            token in str(column).lower()
            for column in summary.get("columns", []) or []
            for token in ("deleted", "edit", "reaction", "read", "seen", "ttl", "expire", "vanish")
        )
    ]
    return {
        "extended_messenger_database_review_profile": {
            "profile_version": "extended-messenger-database-review-v1",
            "service": service,
            "source_track": extended_messenger_source_track(service),
            "table_count": len(table_summaries),
            "message_table_candidates": [name for name in message_tables if name][:25],
            "actor_or_thread_table_candidates": [name for name in actor_tables if name][:25],
            "attachment_table_candidates": [name for name in attachment_tables if name][:25],
            "state_semantics_table_candidates": [name for name in state_tables if name][:25],
            "read_policy": "schema-row-counts-only-no-secret-values",
            "native_decode_status": "inventory-only",
            "deleted_or_ephemeral_semantics_status": "not-validated",
        }
    }
