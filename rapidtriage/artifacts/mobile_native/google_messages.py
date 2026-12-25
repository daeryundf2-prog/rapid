"""SMS, MMS and RCS of Google Messages (``bugle_db``), the default messaging app of Pixel and recent Galaxy phones.

The database grew out of the open AOSP Messaging app: tables, ``sub_id`` and status codes 1-9 and 100-107 are those of
https://android.googlesource.com/platform/packages/apps/Messaging/ (``DatabaseHelper``, ``ParticipantData``, ``MessageData``).
Later status codes follow ALEAPP (googleMessages.py), which read them from the app's code.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .messages import message_fields
from .reader import Database, distinct, filled, integer, text_of
from .times import unix_time

NOT_SELF = -2
SERVICES = {0: "SMS", 1: "MMS", 2: "MMS", 3: "RCS"}
DRAFT, SCHEDULED = 3, 16
FIRST_INCOMING, FIRST_NOTICE = 100, 200
STATES = {
    1: "sent", 2: "delivered", 3: "draft", 4: "pending", 5: "sending", 6: "sending", 7: "pending", 8: "failed", 9: "failed", 11: "displayed",
    12: "canceled", 13: "failed", 14: "sent", 15: "revocation-pending", 16: "scheduled", 17: "failed", 18: "failed", 19: "failed", 21: "failed",
    22: "failed", 23: "deleted", 24: "failed", 27: "failed", 100: "received", 101: "not-downloaded", 102: "not-downloaded", 103: "not-downloaded",
    104: "not-downloaded", 105: "not-downloaded", 106: "not-downloaded", 107: "expired", 108: "received", 109: "displayed", 110: "not-downloaded",
    111: "not-downloaded", 112: "not-downloaded", 115: "not-downloaded", 117: "deleted", 118: "not-downloaded",
}  # fmt: skip
COLUMNS = (
    "_id", "conversation_id", "sender_id", "sent_timestamp", "received_timestamp", "message_protocol", "message_status", "seen", "read",
    "sms_message_uri", "mms_subject", "self_id", "rcs_message_id", "is_hidden", "web_id",
)  # fmt: skip


def google_messages(db: Database) -> Iterator[ArtifactRecord]:
    db.require("messages", "parts", "participants", "conversations")
    people = {}
    for row in db.select(
        "participants", ("_id", "sub_id", "normalized_destination", "send_destination", "display_destination", "full_name"),
        needed=("_id", "sub_id", "normalized_destination"),
    ):  # fmt: skip
        sub_id = integer(row["sub_id"])
        address = text_of(row["normalized_destination"] or row["send_destination"] or row["display_destination"])
        people[row["_id"]] = (address, text_of(row["full_name"]), None if sub_id is None else sub_id != NOT_SELF)
    members: dict[object, list[str]] = defaultdict(list)
    for row in db.select("conversation_participants", ("conversation_id", "participant_id"), needed=("conversation_id", "participant_id")):
        address, _name, is_self = people.get(row["participant_id"], ("", "", None))
        if not is_self:
            members[row["conversation_id"]].append(address)
    titles = {row["_id"]: text_of(row["name"]) for row in db.select("conversations", ("_id", "name"), needed=("_id", "name"))}
    parts: dict[object, list[dict[str, object]]] = defaultdict(list)
    for row in db.select("parts", ("message_id", "text", "uri", "content_type", "file_name", "latitude", "longitude"), needed=("message_id", "text", "content_type")):
        parts[row["message_id"]].append(row)

    for row in db.select("messages", COLUMNS, needed=("_id", "conversation_id", "sender_id", "received_timestamp", "message_protocol", "message_status")):
        content = parts.get(row["_id"], [])
        status, protocol = integer(row["message_status"]), integer(row["message_protocol"])
        if status is not None and status >= FIRST_NOTICE and not content:
            db.skipped[f"내용이 없는 대화방 알림(상태 {status})"] += 1
            continue
        address, name, is_self = people.get(row["sender_id"], ("", "", None))
        direction = _direction(status, is_self)
        others = distinct(members.get(row["conversation_id"], []))
        files = [item for item in content if not text_of(item["content_type"]).startswith("text/")]
        place = next(
            (item for item in content if isinstance(item["latitude"], float) and isinstance(item["longitude"], float) and (item["latitude"] or item["longitude"])),
            None,
        )
        received, sent = unix_time(row["received_timestamp"]), unix_time(row["sent_timestamp"])
        use_sent = not received.iso and bool(sent.iso)
        yield db.row(
            "mobile-message",
            table="messages",
            row_id=row["_id"],
            time=sent if use_sent else received,
            time_column="sent_timestamp" if use_sent else "received_timestamp",
            time_kind="message",
            **message_fields(
                service=SERVICES.get(protocol if protocol is not None else -1, "구글 메시지(종류 미확인)"),
                direction=direction,
                text="\n".join(text_of(item["text"]) for item in content if item["text"]) or text_of(row["mms_subject"]),
                sender=address if direction == "incoming" else "",
                recipients=others if direction in ("outgoing", "draft") else (),
                members=others,
                conversation_id=row["conversation_id"],
                conversation_title=titles.get(row["conversation_id"], ""),
                message_id=row["_id"],
                attachments=[text_of(item["file_name"]) or text_of(item["uri"]).rsplit("/", 1)[-1] or text_of(item["content_type"]) for item in files],
            ),
            app_name="Google Messages",
            message_kind="google-messages",
            message_state=STATES.get(status if status is not None else -1, "unknown"),
            message_subject=text_of(row["mms_subject"]) or None,
            counterpart_name=name or None if direction == "incoming" else None,
            group_conversation=len(others) > 1,
            own_address=people.get(row["self_id"], ("",))[0] or None,
            direction_code=status,
            direction_source="columns:message_status, participants.sub_id",
            date_sent_at=sent.iso or None if direction == "incoming" else None,
            provider_uri=text_of(row["sms_message_uri"]) or None,
            read_state={0: "읽지 않음", 1: "읽음"}.get(integer(row["read"]), ""),
            deleted_state="deleted" if STATES.get(status or 0) == "deleted" else "live",
            latitude=place["latitude"] if place else None,
            longitude=place["longitude"] if place else None,
            location_shared=True if place else None,
            attachment_parts=[filled({"content_type": item["content_type"], "name": item["file_name"], "stored_path": item["uri"]}) for item in files] or None,
            limitation_ko="예약한 메시지이며 시각은 예약한 때입니다. 보냈다는 기록이 아닙니다." if status == SCHEDULED else None,
            raw_fields=filled({key: row[key] for key in ("seen", "rcs_message_id", "is_hidden", "web_id")}),
        )
    for table in ("message_edits", "message_reactions"):
        if count := db.count(table):
            db.unread_tables[table] = count


def _direction(status: int | None, sender_is_self: bool | None) -> str:
    """Status and sender both tell the side; when they disagree neither is believed."""
    if status is not None and status >= FIRST_NOTICE:
        return "system"
    by_status = None if not status else status < FIRST_INCOMING
    if by_status is not None and sender_is_self is not None and by_status != sender_is_self:
        return "unknown"
    mine = sender_is_self if by_status is None else by_status
    if mine is None:
        return "unknown"
    return "draft" if status == DRAFT else "outgoing" if mine else "incoming"
