"""Diff of messenger rows against a trusted tool's output."""

from __future__ import annotations

from collections.abc import Mapping

from ..constants import CHAT_APP_TRUSTED_DIFF_CHECKS, CHAT_APP_TRUSTED_TOOLS
from ..detect import first_mobile_alias
from ..helpers import normalized_mobile_diff_value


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
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in CHAT_APP_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append(
                    {
                        "chat_row_key": key,
                        "field": field,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "chat-app-trusted-diff-v1",
        "gap_id": f"#{number}",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-messenger-output-as-final",
            "blockers": [] if status == "pass" else [blocker],
        },
    }


def index_chat_app_trusted_rows(rows: list[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        service = normalized_mobile_diff_value(first_mobile_alias(row, "service", "app", "platform"))
        conversation_id = normalized_mobile_diff_value(first_mobile_alias(row, "conversation_id", "chat_id", "room_id", "thread_id"))
        message_id = normalized_mobile_diff_value(first_mobile_alias(row, "message_id", "msg_id", "guid", "id"))
        timestamp = normalized_mobile_diff_value(first_mobile_alias(row, "timestamp", "date", "sent_at", "created_at"))
        sender = normalized_mobile_diff_value(first_mobile_alias(row, "sender", "from", "author"))
        recipient = normalized_mobile_diff_value(first_mobile_alias(row, "recipient", "to"))
        text_hash = normalized_mobile_diff_value(first_mobile_alias(row, "message_text_sha256", "text_sha256", "body_sha256"))
        media_hash = normalized_mobile_diff_value(first_mobile_alias(row, "media_reference_sha256", "attachment_sha256", "media_sha256"))
        reaction = normalized_mobile_diff_value(first_mobile_alias(row, "reaction", "emoji", "reactions"))
        deleted_state = normalized_mobile_diff_value(first_mobile_alias(row, "deleted_state", "deleted", "is_deleted"))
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
