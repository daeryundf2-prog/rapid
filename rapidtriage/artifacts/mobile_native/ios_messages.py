"""iMessage, SMS and RCS of iOS (``Library/SMS/sms.db``)."""

from __future__ import annotations

import plistlib
from collections import defaultdict
from collections.abc import Iterator, Mapping
from typing import NamedTuple

from ...core.models import ArtifactRecord
from .._shared import PLIST_READ_ERRORS
from .messages import message_fields
from .reader import Database, distinct, filled, integer, text_of
from .times import apple_time

GROUP_CHAT_STYLE = 43
OBJECT_PLACEHOLDER = "\ufffc"
# WHY: format: https://github.com/ReagentX/imessage-exporter (docs of ``associated_message_type``)
TAPBACKS = {2000: "love", 2001: "like", 2002: "dislike", 2003: "laugh", 2004: "emphasis", 2005: "question", 2006: "emoji", 2007: "sticker"}
COLUMNS = (
    "ROWID", "guid", "text", "attributedBody", "subject", "handle_id", "other_handle", "service", "account", "date", "date_read",
    "date_delivered", "is_from_me", "is_sent", "is_delivered", "is_read", "error", "item_type", "group_title", "group_action_type",
    "associated_message_guid", "associated_message_type", "balloon_bundle_id", "thread_originator_guid", "date_edited",
    "date_retracted", "message_summary_info", "destination_caller_id", "is_audio_message", "cache_has_attachments",
)  # fmt: skip


def ios_messages(db: Database) -> Iterator[ArtifactRecord]:
    db.require("message", "handle")
    handles = {row["rowid"]: text_of(row["id"]) for row in db.select("handle", ("id",), needed=("id",))}
    chats = {
        row["rowid"]: row
        for row in db.select("chat", ("guid", "style", "chat_identifier", "display_name", "service_name", "last_addressed_handle"))
    }
    members: dict[object, list[str]] = defaultdict(list)
    for row in db.select("chat_handle_join", ("chat_id", "handle_id"), needed=("chat_id", "handle_id")):
        members[row["chat_id"]].append(handles.get(row["handle_id"], ""))
    chat_of: dict[object, object] = {}
    for row in db.select("chat_message_join", ("chat_id", "message_id"), needed=("chat_id", "message_id")):
        chat_of.setdefault(row["message_id"], row["chat_id"])
    recoverable = {}
    # WHY: format: iOS 16 "Recently Deleted"
    for row in db.select("chat_recoverable_message_join", ("chat_id", "message_id", "delete_date")):
        recoverable[row["message_id"]] = apple_time(row["delete_date"])
        chat_of.setdefault(row["message_id"], row["chat_id"])
    # WHY: format: iOS 16: parts of a message that were deleted from the phone while the rest stayed
    deleted_parts: dict[object, list[dict[str, object]]] = defaultdict(list)
    for row in db.select("recoverable_message_part", ("message_id", "part_index", "delete_date", "part_text")):
        part = typedstream_text(row["part_text"]) if isinstance(row["part_text"], bytes) else None
        deleted_parts[row["message_id"]].append(filled({"part": row["part_index"], "text": part, "deleted_at": apple_time(row["delete_date"]).iso}))
    files = {row["rowid"]: row for row in db.select("attachment", ("filename", "mime_type", "transfer_name", "total_bytes"))}
    attached: dict[object, list[dict[str, object]]] = defaultdict(list)
    for row in db.select("message_attachment_join", ("message_id", "attachment_id")):
        if row["attachment_id"] in files:
            attached[row["message_id"]].append(files[row["attachment_id"]])

    for row in db.select("message", COLUMNS, needed=("guid", "text", "handle_id", "service", "date", "is_from_me")):
        row_id = row["rowid"]
        chat_id = chat_of.get(row_id)
        chat = chats.get(chat_id, {})
        people = distinct(members.get(chat_id, []))
        handle = handles.get(row["handle_id"], "")
        from_me = integer(row["is_from_me"])
        direction = {0: "incoming", 1: "outgoing"}.get(from_me, "unknown") if from_me is not None else "unknown"
        text, text_source = _text(row)
        is_group = integer(chat.get("style")) == GROUP_CHAT_STYLE or len(people) > 1
        others = people or distinct([handle, "" if is_group else text_of(chat.get("chat_identifier"))])
        media = attached.get(row_id, [])
        read, delivered = apple_time(row["date_read"]), apple_time(row["date_delivered"])
        edited, retracted = apple_time(row["date_edited"]), apple_time(row["date_retracted"])
        history = _history(row["message_summary_info"], has_text=bool(text or media))
        if history.unsent and not retracted.iso and not history.versions:
            # WHY: format: iOS 17 leaves date_retracted at 0 and writes the time of the withdrawal to date_edited.
            edited, retracted = retracted, edited
        deleted = recoverable.get(row_id)
        withdrawn = history.unsent or ("all" if retracted.iso else "")
        if withdrawn == "all" and not text:
            text_source = "none-unsent"
        reaction = _reaction(integer(row["associated_message_type"]) or 0)
        yield db.row(
            "mobile-message",
            table="message",
            row_id=row_id,
            time=apple_time(row["date"]),
            time_column="date",
            time_kind="message",
            **message_fields(
                service=text_of(row["service"]),
                direction=direction,
                text=text,
                sender=handle if direction == "incoming" else "",
                recipients=(others if is_group else [handle] if handle else others) if direction == "outgoing" else (),
                members=others,
                conversation_id=chat_id,
                conversation_title=text_of(chat.get("display_name")) or ("" if is_group else text_of(chat.get("chat_identifier"))),
                message_id=row["guid"],
                attachments=[text_of(item["transfer_name"] or item["filename"]) or "(이름 없음)" for item in media],
            ),
            message_kind="system-event" if integer(row["item_type"]) else "reaction" if reaction else "message",
            message_text_source=text_source,
            message_state=_state(row, direction),
            group_conversation=is_group,
            own_address=text_of(row["destination_caller_id"]) or text_of(chat.get("last_addressed_handle")) or None,
            direction_code=from_me,
            direction_source="column:is_from_me",
            read_at=read.iso or None,
            delivered_at=delivered.iso or None,
            edited_at=edited.iso or None,
            retracted_at=retracted.iso or None,
            deleted_at=deleted.iso or None if deleted else None,
            deleted_state="recently-deleted" if deleted is not None else {"all": "retracted", "part": "partly-retracted"}.get(withdrawn, "live"),
            previous_versions=history.versions or None,
            previous_version_count=len(history.versions) or None,
            deleted_parts=deleted_parts.get(row_id),
            limitation_ko=_history_note(withdrawn, history),
            reaction=reaction or None,
            reaction_to_message_id=text_of(row["associated_message_guid"]) or None,
            reply_to_message_id=text_of(row["thread_originator_guid"]) or None,
            message_subject=text_of(row["subject"]) or None,
            attachment_parts=[filled({"stored_path": item["filename"], "content_type": item["mime_type"], "size": item["total_bytes"]}) for item in media]
            or None,
            raw_fields=filled({key: row[key] for key in ("account", "error", "item_type", "group_title", "group_action_type", "associated_message_type", "balloon_bundle_id")}),
        )


class History(NamedTuple):
    """What ``message_summary_info`` tells of a message that was edited or taken back."""

    versions: list[dict[str, object]]
    unsent: str = ""
    readable: bool = True


def _history(blob: object, *, has_text: bool) -> History:
    """``ec``: every text of each edited part, the current one last; ``rp``: the parts that were unsent; ``otr``: all parts
    as first sent (https://github.com/ReagentX/imessage-exporter, ``message_summary_info``)."""
    if not isinstance(blob, bytes) or not blob:
        return History([])
    try:
        summary = plistlib.loads(blob)
    except PLIST_READ_ERRORS:
        return History([], readable=False)
    if not isinstance(summary, Mapping):
        return History([], readable=False)
    taken_back = {str(part) for part in summary["rp"]} if isinstance(summary.get("rp"), list) else set()
    versions: list[dict[str, object]] = []
    edits = summary.get("ec")
    for part, texts in edits.items() if isinstance(edits, Mapping) else ():
        texts = [item for item in texts if isinstance(item, Mapping)] if isinstance(texts, list) else []
        # WHY: format: the last text of a part is the one the message shows, unless that part was taken back.
        for number, item in enumerate(texts if str(part) in taken_back else texts[:-1], 1):
            old = typedstream_text(item["t"]) if isinstance(item.get("t"), bytes) else None
            entry: dict[str, object] = {"version": number, "written_at": apple_time(item.get("d")).iso, "text": (old or "").replace(OBJECT_PLACEHOLDER, "")}
            if len(edits) > 1:
                entry["part"] = str(part)
            if old is None:
                entry["status"] = "unreadable"
            versions.append(entry)
    parts = summary.get("otr")
    every = taken_back >= {str(part) for part in parts} if isinstance(parts, Mapping) and parts else not has_text
    return History(versions, "" if not taken_back else "all" if every else "part")


def _history_note(withdrawn: str, history: History) -> str | None:
    notes = []
    if withdrawn == "all":
        notes.append("보낸 사람이 전송을 취소한 메시지입니다. 취소 전 본문은 이 행에 남아 있지 않습니다." if not history.versions else "보낸 사람이 전송을 취소한 메시지입니다.")
    elif withdrawn == "part":
        notes.append("보낸 사람이 메시지 일부의 전송을 취소했습니다.")
    if history.versions:
        notes.append(f"편집한 메시지입니다. 편집 전 본문 {len(history.versions)}개가 '편집 전 본문'에 있습니다.")
    if not history.readable:
        notes.append("편집·전송 취소 기록(message_summary_info)을 읽지 못해 편집하거나 취소했는지 알 수 없습니다.")
    return " ".join(notes) or None


def _state(row: dict[str, object], direction: str) -> str:
    if integer(row["error"]):
        return "failed"
    if direction == "outgoing":
        return "delivered" if integer(row["is_delivered"]) else "sent" if integer(row["is_sent"]) else "not-confirmed-sent"
    return "received" if direction == "incoming" else "unknown"


def _reaction(code: int) -> str:
    if code in TAPBACKS:
        return TAPBACKS[code]
    return f"removed:{TAPBACKS[code - 1000]}" if code - 1000 in TAPBACKS else ""


def _text(row: dict[str, object]) -> tuple[str, str]:
    """Message text and where it came from; iOS 14 and later often fill only ``attributedBody``."""
    plain = text_of(row["text"]).replace(OBJECT_PLACEHOLDER, "")
    if plain:
        return plain, "text"
    body = row["attributedBody"]
    if not isinstance(body, bytes) or not body:
        return "", "none"
    decoded = typedstream_text(body)
    if decoded is None:
        return "", "attributed-body-unreadable"
    return decoded.replace(OBJECT_PLACEHOLDER, ""), "attributedBody"


def typedstream_text(blob: bytes) -> str | None:
    """The string of an ``NSAttributedString`` in Apple's typedstream format, or None when the bytes do not hold one.

    The first string object follows its class name ``NSString`` as ``84 01 '+' <length> <UTF-8>``; a length over 127 is
    written as ``81`` and two bytes or ``82`` and four bytes, little endian.
    """
    if b"streamtyped" not in blob[:16]:
        return None
    name = blob.find(b"NSString")
    marker = blob.find(b"\x84\x01+", name, name + 32) if name >= 0 else -1
    if marker < 0:
        return None
    start = marker + 3
    if start >= len(blob):
        return None
    width = {0x81: 2, 0x82: 4}.get(blob[start], 0)
    if not width and blob[start] > 0x7F:
        return None
    length = int.from_bytes(blob[start + 1 : start + 1 + width], "little") if width else blob[start]
    data = blob[start + 1 + width : start + 1 + width + length]
    if len(data) != length:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None
