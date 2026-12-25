"""The fields every message row shares, whichever app stored it."""

from __future__ import annotations

from collections.abc import Sequence

from .._shared import sha256_text
from .constants import MAX_TEXT_CHARS
from .reader import distinct

PREVIEW_CHARS = 240


def message_fields(
    *,
    service: str,
    direction: str,
    text: str,
    sender: str = "",
    recipients: Sequence[str] = (),
    members: Sequence[str] = (),
    conversation_id: object = None,
    conversation_title: str = "",
    message_id: object = None,
    attachments: Sequence[str] = (),
) -> dict[str, object]:
    """``sender`` and ``recipients`` hold only people the store names for this message; the phone's owner stays empty."""
    recipients = distinct(recipients)
    counterparts = [sender] if direction == "incoming" and sender else recipients if direction != "incoming" else []
    if not counterparts:
        counterparts = distinct(members) if len(distinct(members)) == 1 else []
    fields: dict[str, object] = {
        "event_type": "message",
        "message_role_basis": "source-database-columns",
        "service": service,
        "direction": direction,
        "sender": sender,
        "recipient": ", ".join(recipients),
        "counterpart": ", ".join(counterparts),
        "participants": distinct([sender, *recipients, *members]),
        "conversation_id": "" if conversation_id is None else str(conversation_id),
        "conversation_title": conversation_title,
        "message_id": "" if message_id is None else str(message_id),
        "message_text": text[:MAX_TEXT_CHARS],
        "message_text_preview": text[:PREVIEW_CHARS],
        "message_text_sha256": sha256_text(text) if text else "",
        "attachments": list(attachments),
        "attachment_count": len(attachments),
    }
    if len(text) > MAX_TEXT_CHARS:
        fields["message_text_truncated_from"] = len(text)
    if not counterparts:
        fields["counterpart_status"] = "unknown"
    if direction == "unknown":
        fields["direction_status"] = "unknown"
    return fields
