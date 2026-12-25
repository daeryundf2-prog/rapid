"""Facebook Messenger of Android: ``threads_db2`` (until about 2021) and the ``msys_database`` that replaced it.

Meta publishes no schema. Tables follow ALEAPP (FacebookMessenger.py). ``threads_db2`` was compared with a public Pixel 3
image and its written log; no ``msys_database`` was at hand here, and its rows say so.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator, Mapping
from urllib.parse import unquote

from ...core.evidence_json import evidence_json
from ...core.models import ArtifactRecord
from .._shared import JSON_READ_ERRORS, read_prefix
from .messages import message_fields
from .reader import Database, distinct, filled, integer, text_of
from .times import unix_time

SERVICE = "Facebook Messenger"
USER_KEY = "FACEBOOK:"
PLACEHOLDER = -1
MAP_POINT = re.compile(r"maps\?q=(-?\d{1,3}\.\d+),\s*(-?\d{1,3}\.\d+)")
MSYS_BASIS_KO = "Meta가 공개하지 않은 형식이라 공개 도구 ALEAPP의 설명을 따라 읽었고, 실제 휴대폰 원본으로 확인하지 못했습니다."


def _json(value: object) -> object:
    try:
        return evidence_json(text_of(value)) if value else None
    except JSON_READ_ERRORS:
        return None


def _entries(value: object) -> list[Mapping[str, object]]:
    parsed = _json(value)
    return [item for item in parsed if isinstance(item, Mapping)] if isinstance(parsed, list) else []


def _side(account: str, sender: str) -> str:
    return "unknown" if not account or not sender else "outgoing" if sender == account else "incoming"


def messenger_threads(db: Database) -> Iterator[ArtifactRecord]:
    db.require("messages", "threads")
    account = read_prefix(db.source.path.with_name("threads_db2-uid"), 64).decode("ascii", "replace").strip()
    names = {
        text_of(row["user_key"]).removeprefix(USER_KEY): text_of(row["name"])
        for row in db.select("thread_users", ("user_key", "name"), needed=("user_key", "name"))
    }
    members: dict[object, list[str]] = defaultdict(list)
    for row in db.select("thread_participants", ("thread_key", "user_key"), needed=("thread_key", "user_key")):
        user = text_of(row["user_key"]).removeprefix(USER_KEY)
        if user != account:
            members[row["thread_key"]].append(user)
    titles = {row["thread_key"]: text_of(row["name"]) for row in db.select("threads", ("thread_key", "name"), needed=("thread_key",))}
    reactions: dict[object, list[str]] = defaultdict(list)
    for row in db.select("message_reactions", ("msg_id", "user_key", "reaction")):
        user = text_of(row["user_key"]).removeprefix(USER_KEY)
        reactions[row["msg_id"]].append(f"{names.get(user) or user}: {text_of(row['reaction'])}")
    columns = (
        "_id", "msg_id", "thread_key", "text", "sender", "timestamp_ms", "timestamp_sent_ms", "attachments", "shares", "sticker_id", "msg_type",
        "generic_admin_message_extensible_data", "source", "send_error",
    )  # fmt: skip
    for row in db.select("messages", columns, needed=("msg_id", "thread_key", "text", "sender", "timestamp_ms", "msg_type")):
        kind_code = integer(row["msg_type"])
        if kind_code == PLACEHOLDER:
            db.skipped["대화방 자리표시 행"] += 1
            continue
        author = _json(row["sender"])
        sender = text_of(author.get("user_key")).removeprefix(USER_KEY) if isinstance(author, Mapping) else ""
        if sender and isinstance(author, Mapping) and author.get("name"):
            names.setdefault(sender, text_of(author["name"]))
        others = distinct(members.get(row["thread_key"], []))
        admin = _json(row["generic_admin_message_extensible_data"])
        if isinstance(admin, Mapping) and "call" in text_of(admin.get("event")) and admin.get("call_duration") is not None:
            yield _ended_call(db, row, admin, sender, _side(account, sender), others, names)
            continue
        shares, files = _entries(row["shares"]), _entries(row["attachments"])
        point = next((found for share in shares if (found := MAP_POINT.search(unquote(unquote(text_of(share.get("href"))))))), None)
        shared = "\n".join(" - ".join(distinct([text_of(share.get("name")), text_of(share.get("description"))])) for share in shares)
        notice = kind_code == 8 or admin is not None
        yield _message(
            db, "messages", row["_id"], row["timestamp_ms"], "timestamp_ms",
            direction="system" if notice else _side(account, sender), sender=sender, members=others, thread=row["thread_key"],
            title=titles.get(row["thread_key"], ""), names=names, text=text_of(row["text"]) or shared, message_id=row["msg_id"],
            attachments=[text_of(item.get("filename")) or text_of(item.get("mime_type")) for item in files],
            message_kind="notice" if notice else "location" if point else "share" if shares else "sticker" if row["sticker_id"] else "message",
            message_type_code=kind_code, own_account_id=account or None, reactions=reactions.get(row["msg_id"]) or None,
            shared_links=[text_of(share.get("href")) for share in shares if share.get("href")] or None,
            latitude=float(point[1]) if point else None, longitude=float(point[2]) if point else None, location_shared=True if point else None,
            attachment_parts=[filled({"content_type": item.get("mime_type"), "name": item.get("filename"), "size": item.get("file_size")}) for item in files] or None,
            limitation_ko=None if account else "계정 번호 파일(threads_db2-uid)이 없어 보냄과 받음을 가르지 못했습니다.",
            raw_fields=filled({key: row[key] for key in ("sticker_id", "source", "timestamp_sent_ms")}),
        )  # fmt: skip


def _message(
    db: Database, table: str, row_id: object, time: object, column: str, *, direction: str, sender: str, members: list[str], thread: object, title: str,
    names: Mapping[str, str], text: str, message_id: object, attachments: list[str], **values: object,
) -> ArtifactRecord:  # fmt: skip
    fields = message_fields(
        service=SERVICE, direction=direction, text=text, sender=sender if direction == "incoming" else "", recipients=members if direction == "outgoing" else (),
        members=members, conversation_id=thread, conversation_title=title or ", ".join(distinct([names.get(item, "") for item in members])),
        message_id=message_id, attachments=attachments,
    )  # fmt: skip
    person = str(fields["counterpart"])
    return db.row(
        "mobile-message", table=table, row_id=row_id, time=unix_time(time), time_column=column, time_kind="message", **fields,
        counterpart_name=names.get(person) or None, sender_name=names.get(sender) or None, group_conversation=len(members) > 1,
        direction_source="sender compared with the account of the database", deleted_state="live", **values,
    )  # fmt: skip


def _ended_call(
    db: Database, row: Mapping[str, object], admin: Mapping[str, object], sender: str, direction: str, others: list[str], names: Mapping[str, str]
) -> ArtifactRecord:
    """A call that the chat notes when it ends. On the public image the sender of the note is who called."""
    duration = integer(admin.get("call_duration"))
    end = integer(row["timestamp_ms"])
    start = unix_time(end - duration * 1000) if end and duration is not None else unix_time(None)
    person = others[0] if len(others) == 1 else sender if direction == "incoming" else ""
    return db.row(
        "mobile-call",
        table="messages",
        row_id=row["_id"],
        time=unix_time(row["timestamp_ms"]),
        time_column="timestamp_ms",
        time_kind="ended",
        event_type="call",
        service=SERVICE,
        phone_number=person,
        participants=others,
        contact_name=names.get(person, ""),
        direction=direction,
        call_status="connected" if duration else "not-connected",
        call_type={"incoming": "수신", "outgoing": "발신"}.get(direction, "불명") + ("" if duration else "(연결 안 됨)"),
        call_type_source="messages.sender",
        duration_seconds=duration,
        call_started_at=start.iso or None,
        video_call=admin.get("video") is True,
        deleted_state="live",
        risk_flags=[],
        limitation_ko="시각은 통화가 끝나 대화방에 기록된 때이고, 시작 시각은 여기서 통화 길이를 뺀 값입니다.",
        raw_fields=filled({key: admin.get(key) for key in ("event", "caller_id", "callee_id")}),
    )


def messenger_msys(db: Database) -> Iterator[ArtifactRecord]:
    if not (db.has("messages") or db.has("client_messages")):
        db.require("messages", "client_messages")
    account = db.source.path.name.rpartition("_")[2]
    for row in db.select("_user_info", ("facebook_user_id",)):
        account = text_of(row["facebook_user_id"]) or account
    names = {text_of(row["id"]): text_of(row["name"]) for row in db.select("contacts", ("id", "name"), needed=("id", "name"))}
    members: dict[object, list[str]] = defaultdict(list)
    for row in db.select("participants", ("thread_key", "contact_id"), needed=("thread_key", "contact_id")):
        if text_of(row["contact_id"]) != account:
            members[row["thread_key"]].append(text_of(row["contact_id"]))
    yield from _server_messages(db, account, names, members)
    yield from _encrypted_chat_messages(db, account, names)
    for row in db.select("call_log", ("call_timestamp_ms", "call_duration", "call_direction", "call_media_type", "thread_key"), needed=("call_timestamp_ms", "call_duration", "thread_key")):
        others = distinct(members.get(row["thread_key"], []))
        yield db.row(
            "mobile-call", table="call_log", row_id=row["rowid"], time=unix_time(row["call_timestamp_ms"]), time_column="call_timestamp_ms", time_kind="call",
            event_type="call", service=SERVICE, phone_number=", ".join(others) or text_of(row["thread_key"]), participants=others,
            contact_name=", ".join(distinct([names.get(item, "") for item in others])) or names.get(text_of(row["thread_key"]), ""),
            direction="unknown", call_status="unknown", call_type="불명", call_type_code=integer(row["call_direction"]), duration_seconds=integer(row["call_duration"]),
            deleted_state="live", risk_flags=[], schema_basis_ko=MSYS_BASIS_KO,
            limitation_ko="발신·수신을 나타내는 숫자의 뜻이 확인되지 않아 원본 숫자(call_type_code)로만 남겼습니다.",
            raw_fields=filled({"call_media_type": row["call_media_type"]}),
        )  # fmt: skip


def _server_messages(db: Database, account: str, names: Mapping[str, str], members: Mapping[object, list[str]]) -> Iterator[ArtifactRecord]:
    files: dict[object, list[dict[str, object]]] = defaultdict(list)
    for row in db.select("attachments", ("message_id", "filename", "title_text", "playable_url_mime_type")):
        files[row["message_id"]].append(row)
    columns = ("message_id", "thread_key", "sender_id", "timestamp_ms", "text", "is_admin_message")
    for row in db.select("messages", columns, needed=columns[:5]):
        sender = text_of(row["sender_id"])
        attached = files.get(row["message_id"], [])
        yield _message(
            db, "messages", row["rowid"], row["timestamp_ms"], "timestamp_ms",
            direction="system" if integer(row["is_admin_message"]) else _side(account, sender), sender=sender,
            members=distinct(members.get(row["thread_key"], [])), thread=row["thread_key"], title=names.get(text_of(row["thread_key"]), ""), names=names,
            text=text_of(row["text"]), message_id=row["message_id"],
            attachments=[text_of(item["filename"] or item["title_text"] or item["playable_url_mime_type"]) or "(이름 없음)" for item in attached],
            message_kind="message", own_account_id=account, schema_basis_ko=MSYS_BASIS_KO,
        )  # fmt: skip


def _encrypted_chat_messages(db: Database, account: str, names: Mapping[str, str]) -> Iterator[ArtifactRecord]:
    """``client_messages``: chats that are end-to-end encrypted on the way and stored here as plain text."""
    server_ids: dict[object, str] = {}
    for row in db.select("fb_transport_contacts", ("client_contact_pk", "server_contact_id"), needed=("client_contact_pk", "server_contact_id")):
        known = server_ids.setdefault(row["client_contact_pk"], text_of(row["server_contact_id"]))
        if known != text_of(row["server_contact_id"]):
            server_ids[row["client_contact_pk"]] = ""
    members: dict[object, list[str]] = defaultdict(list)
    for row in db.select("client_participants", ("thread_pk", "contact_pk"), needed=("thread_pk", "contact_pk")):
        if (person := server_ids.get(row["contact_pk"], "")) != account:
            members[row["thread_pk"]].append(person)
    titles = {row["pk"]: text_of(row["thread_name"] or row["default_thread_name"]) for row in db.select("client_threads", ("pk", "thread_name", "default_thread_name"))}
    files: dict[object, list[str]] = defaultdict(list)
    for row in db.select("client_attachments", ("message_pk", "mime_type")):
        files[row["message_pk"]].append(text_of(row["mime_type"]) or "(형식 불명)")
    columns = ("pk", "thread_pk", "sender_contact_pk", "display_ts_ms", "authoritative_ts_ms", "text")
    for row in db.select("client_messages", columns, needed=("pk", "thread_pk", "sender_contact_pk", "display_ts_ms", "text")):
        sender = server_ids.get(row["sender_contact_pk"], "")
        exact = (integer(row["authoritative_ts_ms"]) or 0) > 0
        # WHY: format: rows without a time of their own hold the smallest 64-bit number.
        shown = row["display_ts_ms"] if (integer(row["display_ts_ms"]) or 0) > 0 else None
        yield _message(
            db, "client_messages", row["pk"], row["authoritative_ts_ms"] if exact else shown, "authoritative_ts_ms" if exact else "display_ts_ms",
            direction=_side(account, sender), sender=sender, members=distinct(members.get(row["thread_pk"], [])), thread=f"client:{row['thread_pk']}",
            title=titles.get(row["thread_pk"], ""), names=names, text=text_of(row["text"]), message_id=row["pk"], attachments=files.get(row["pk"], []),
            message_kind="message", own_account_id=account, schema_basis_ko=MSYS_BASIS_KO,
        )  # fmt: skip
