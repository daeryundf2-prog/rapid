"""Diff of messenger rows against a trusted tool's output."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.trusted_diff import compare_trusted_rows
from ..._shared import trusted_field_reader
from ..constants import CHAT_APP_TRUSTED_DIFF_CHECKS, CHAT_APP_TRUSTED_TOOLS


def build_chat_app_trusted_diff(
    number: int,
    rapid_rows: list[Mapping[str, object]],
    trusted_rows: list[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    _, blocker = CHAT_APP_TRUSTED_DIFF_CHECKS.get(number, ("trusted messenger diff pass", "messenger-trusted-diff-required"))
    rapid_index = index_chat_app_trusted_rows(rapid_rows)
    trusted_index = index_chat_app_trusted_rows(trusted_rows)
    return compare_trusted_rows(
        rapid_index,
        trusted_index,
        trusted_tool=trusted_tool,
        recognized_tools=CHAT_APP_TRUSTED_TOOLS,
        mode="chat-app-trusted-diff-v1",
        key_label="chat_row_key",
        failed_decision="do-not-use-messenger-output-as-final",
        blockers=[blocker],
        identity={"service", "conversation_id", "message_id"},
        gap_id=f"#{number}",
    )


def index_chat_app_trusted_rows(rows: list[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        field = trusted_field_reader(row)
        service = field("service", "app", "platform")
        conversation_id = field("conversation_id", "chat_id", "room_id", "thread_id")
        message_id = field("message_id", "msg_id", "guid", "id")
        timestamp = field("timestamp", "date", "sent_at", "created_at")
        sender = field("sender", "from", "author")
        recipient = field("recipient", "to")
        text_hash = field("message_text_sha256", "text_sha256", "body_sha256")
        media_hash = field("media_reference_sha256", "attachment_sha256", "media_sha256")
        reaction = field("reaction", "emoji", "reactions")
        deleted_state = field("deleted_state", "deleted", "is_deleted")
        key = "|".join(
            item
            for item in (
                service,
                conversation_id,
                message_id,
                timestamp,
                sender,
                recipient,
            )
            if item
        )
        if not key:
            continue
        indexed[key] = {
            "service": service,
            "conversation_id": conversation_id,
            "message_id": message_id,
            "timestamp": timestamp,
            "sender": sender,
            "recipient": recipient,
            "message_text_sha256": text_hash,
            "media_reference_sha256": media_hash,
            "reaction": reaction,
            "deleted_state": deleted_state,
        }
    return indexed
