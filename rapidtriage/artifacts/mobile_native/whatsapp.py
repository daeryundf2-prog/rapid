"""WhatsApp of Android (plain ``msgstore.db``, ``wa.db``) and iOS (``ChatStorage.sqlite``).

WhatsApp publishes no schema; tables follow the published forensic studies (Anglano, https://arxiv.org/abs/1507.07739) and
ALEAPP / iLEAPP. Codes without a public meaning are kept as numbers.
"""

from __future__ import annotations

from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .messages import message_fields
from .reader import Database, distinct, filled, integer, text_of
from .times import apple_time, unix_time

GROUP = "@g.us"
ANDROID_KINDS = {
    0: "text", 1: "image", 2: "audio", 3: "video", 4: "contact", 5: "location", 7: "system", 9: "document", 13: "gif", 15: "deleted",
    16: "live-location", 20: "sticker", 90: "call",
}  # fmt: skip
IOS_KINDS = {0: "text", 1: "image", 2: "video", 3: "audio", 4: "contact", 5: "location", 6: "system", 7: "link", 8: "document", 10: "system", 14: "deleted", 15: "sticker"}
KIND_LABELS = {
    "image": "사진", "audio": "음성", "video": "동영상", "contact": "연락처", "location": "위치", "live-location": "실시간 위치", "document": "문서",
    "gif": "GIF", "sticker": "스티커", "deleted": "삭제된 메시지", "system": "시스템 알림", "call": "통화", "link": "링크",
}  # fmt: skip
LEGACY_SYSTEM_STATUS = 6


def _jid_number(jid: str) -> str:
    user, _, server = jid.partition("@")
    user = user.split(":")[0].split(".")[0]
    return f"+{user}" if server == "s.whatsapp.net" and user.isdigit() else ""


def _message(
    db: Database, *, table: str, row_id: object, time: object, apple: bool, column: str, from_me: object, chat: str, title: str, author: str,
    text: str, kind: str, code: object, message_id: object, names: dict[str, str], place: dict[str, object] | None = None,
    media: dict[str, object] | None = None, **values: object,
) -> ArtifactRecord:  # fmt: skip
    group = chat.endswith(GROUP)
    mine = integer(from_me)
    direction = "system" if kind == "system" else {0: "incoming", 1: "outgoing"}.get(mine, "unknown") if mine is not None else "unknown"
    sender = (author or ("" if group else chat)) if direction == "incoming" else ""
    media = media or {}
    place = {key: value for key, value in (place or {}).items() if value not in (None, "")}
    fields = message_fields(
        service="WhatsApp",
        direction=direction,
        text=text,
        sender=sender,
        recipients=[chat] if direction == "outgoing" else (),
        members=() if group else [chat],
        conversation_id=chat,
        conversation_title=title or names.get(chat, ""),
        message_id=message_id,
        attachments=[text_of(media.get("name") or media.get("stored_path")) or KIND_LABELS.get(kind, kind)] if kind in ("image", "audio", "video", "document", "gif", "sticker") else (),
    )
    if not text and kind != "text":
        fields["message_text_preview"] = f"({KIND_LABELS.get(kind, kind)})"
    person = str(fields["counterpart"])
    return db.row(
        "mobile-message",
        table=table,
        row_id=row_id,
        time=apple_time(time) if apple else unix_time(time),
        time_column=column,
        time_kind="message",
        **fields,
        counterpart_number=_jid_number(person) or None,
        counterpart_name=names.get(person) or None,
        group_conversation=group,
        message_kind=kind,
        message_type_code=code,
        direction_code=mine,
        attachment_parts=[media] if media else None,
        location_shared=True if place else None,
        **place,
        deleted_state="deleted-by-sender" if kind == "deleted" else "live",
        **values,
    )


def _place(latitude: object, longitude: object, *names: object) -> dict[str, object]:
    if not isinstance(latitude, (int, float)) or not isinstance(longitude, (int, float)) or (latitude == 0 and longitude == 0):
        return {}
    return {"latitude": float(latitude), "longitude": float(longitude), "location_label": ", ".join(distinct([text_of(name) for name in names]))}


def whatsapp_contacts(db: Database) -> Iterator[ArtifactRecord]:
    db.require("wa_contacts")
    names: dict[str, str] = db.shared.setdefault(("whatsapp", db.source.shared_folder), {})  # type: ignore[assignment]
    for row in db.select("wa_contacts", ("_id", "jid", "number", "display_name", "given_name", "family_name", "wa_name", "status")):
        jid = text_of(row["jid"])
        saved = text_of(row["display_name"]) or " ".join(distinct([text_of(row["given_name"]), text_of(row["family_name"])]))
        own = text_of(row["wa_name"])
        if saved or own:
            names[jid] = saved or own
        if jid.endswith(("@newsletter", "@broadcast")):
            continue
        yield db.row(
            "mobile-contact",
            table="wa_contacts",
            row_id=row["_id"] if row["_id"] is not None else row["rowid"],
            event_type="contact",
            service="WhatsApp",
            contact_id=jid,
            contact_name=saved,
            profile_name=own or None,
            phone_number=text_of(row["number"]) or _jid_number(jid),
            status_text=text_of(row["status"]) or None,
            deleted_state="live",
        )


def whatsapp_android(db: Database) -> Iterator[ArtifactRecord]:
    names: dict[str, str] = db.shared.get(("whatsapp", db.source.shared_folder), {})  # type: ignore[assignment]
    if db.count("message"):
        yield from _modern(db, names)
    elif db.has("messages") and "key_remote_jid" in db.columns("messages"):
        yield from _legacy(db, names)
    else:
        db.require("message", "chat", "jid")
    yield from _calls(db, names)


def _legacy(db: Database, names: dict[str, str]) -> Iterator[ArtifactRecord]:
    subjects = {text_of(row["key_remote_jid"]): text_of(row["subject"]) for row in db.select("chat_list", ("key_remote_jid", "subject"))}
    columns = (
        "_id", "key_remote_jid", "key_from_me", "key_id", "status", "data", "timestamp", "received_timestamp", "media_wa_type", "media_mime_type",
        "media_name", "media_caption", "media_size", "media_url", "latitude", "longitude", "remote_resource", "quoted_row_id", "starred",
    )  # fmt: skip
    for row in db.select("messages", columns, needed=("key_remote_jid", "key_from_me", "data", "timestamp", "media_wa_type")):
        chat = text_of(row["key_remote_jid"])
        if chat in ("", "-1"):  # WHY: format: the first row is a placeholder without a chat.
            continue
        code = integer(row["media_wa_type"]) or 0
        kind = "system" if integer(row["status"]) == LEGACY_SYSTEM_STATUS else ANDROID_KINDS.get(code, "unknown")
        incoming = integer(row["key_from_me"]) == 0
        received = unix_time(row["received_timestamp"]) if incoming else None
        media = filled({"name": row["media_name"], "content_type": row["media_mime_type"], "size": row["media_size"] or None})
        yield _message(
            db, table="messages", row_id=row["_id"], time=row["timestamp"], apple=False, column="timestamp", from_me=row["key_from_me"], chat=chat,
            title=subjects.get(chat, ""), author=text_of(row["remote_resource"]),
            text=("" if kind in ("image", "video", "audio", "sticker", "gif") else text_of(row["data"])) or text_of(row["media_caption"]),
            kind=kind, code=code, message_id=row["key_id"], names=names, media=media if "content_type" in media else None,
            place=_place(row["latitude"], row["longitude"], row["media_name"]),
            received_at=received.iso or None if received else None, message_status_code=integer(row["status"]),
        )  # fmt: skip


def _modern(db: Database, names: dict[str, str]) -> Iterator[ArtifactRecord]:
    db.require("message", "chat", "jid")
    jids = _jids(db)
    chats = {row["_id"]: (jids.get(row["jid_row_id"], ""), text_of(row["subject"])) for row in db.select("chat", ("_id", "jid_row_id", "subject"), needed=("_id", "jid_row_id"))}
    media = {
        row["message_row_id"]: filled({"name": row["media_name"], "content_type": row["mime_type"], "size": row["file_size"], "stored_path": row["file_path"]})
        for row in db.select("message_media", ("message_row_id", "media_name", "mime_type", "file_size", "file_path"))
    }
    places = {
        row["message_row_id"]: _place(row["latitude"], row["longitude"], row["place_name"], row["place_address"])
        for row in db.select("message_location", ("message_row_id", "latitude", "longitude", "place_name", "place_address"))
    }
    columns = ("_id", "chat_row_id", "from_me", "key_id", "sender_jid_row_id", "status", "timestamp", "received_timestamp", "message_type", "text_data")
    for row in db.select("message", columns, needed=("_id", "chat_row_id", "from_me", "sender_jid_row_id", "timestamp", "message_type", "text_data")):
        chat, subject = chats.get(row["chat_row_id"], ("", ""))
        if not chat and integer(row["_id"]) == 1 and not row["timestamp"]:
            continue
        code = integer(row["message_type"])
        received = unix_time(row["received_timestamp"]) if integer(row["from_me"]) == 0 else None
        yield _message(
            db, table="message", row_id=row["_id"], time=row["timestamp"], apple=False, column="timestamp", from_me=row["from_me"], chat=chat,
            title=subject, author=jids.get(row["sender_jid_row_id"], ""), text=text_of(row["text_data"]),
            kind=ANDROID_KINDS.get(code if code is not None else -1, "unknown"), code=code, message_id=row["key_id"], names=names,
            media=media.get(row["_id"]), place=places.get(row["_id"]),
            received_at=received.iso or None if received else None, message_status_code=integer(row["status"]),
        )  # fmt: skip


def _jids(db: Database) -> dict[object, str]:
    """Row id -> address; a hidden id (``@lid``) is given as the phone number the app maps it to."""
    jids = {
        row["_id"]: text_of(row["raw_string"]) or f"{text_of(row['user'])}@{text_of(row['server'])}"
        for row in db.select("jid", ("_id", "user", "server", "raw_string"))
    }
    numbers = {row["lid_row_id"]: jids[row["jid_row_id"]] for row in db.select("jid_map", ("lid_row_id", "jid_row_id")) if row["jid_row_id"] in jids}
    return {**jids, **numbers}


def _calls(db: Database, names: dict[str, str]) -> Iterator[ArtifactRecord]:
    if not db.count("call_log"):
        return
    jids = _jids(db)
    for row in db.select("call_log", ("_id", "jid_row_id", "from_me", "call_id", "timestamp", "video_call", "duration", "call_result"), needed=("jid_row_id", "from_me", "timestamp", "duration")):
        mine, duration = integer(row["from_me"]), integer(row["duration"])
        direction = {0: "incoming", 1: "outgoing"}.get(mine, "unknown") if mine is not None else "unknown"
        person = jids.get(row["jid_row_id"], "")
        connected = bool(duration)
        yield db.row(
            "mobile-call",
            table="call_log",
            row_id=row["_id"] if row["_id"] is not None else row["rowid"],
            time=unix_time(row["timestamp"]),
            time_column="timestamp",
            time_kind="call",
            event_type="call",
            service="WhatsApp",
            phone_number=_jid_number(person) or person,
            participants=distinct([person]),
            contact_name=names.get(person, ""),
            direction=direction,
            call_status="connected" if connected else "not-connected",
            call_type={"incoming": "수신", "outgoing": "발신"}.get(direction, "불명") + ("" if connected else "(연결 안 됨)"),
            call_type_code=integer(row["call_result"]),
            call_type_source="columns:from_me, duration",
            duration_seconds=duration,
            video_call=bool(integer(row["video_call"])),
            deleted_state="live",
            risk_flags=[],
        )


def whatsapp_ios(db: Database) -> Iterator[ArtifactRecord]:
    db.require("ZWAMESSAGE", "ZWACHATSESSION")
    chats = {row["Z_PK"]: row for row in db.select("ZWACHATSESSION", ("Z_PK", "ZCONTACTJID", "ZPARTNERNAME"), needed=("Z_PK", "ZCONTACTJID"))}
    names = {text_of(row["ZCONTACTJID"]): text_of(row["ZPARTNERNAME"]) for row in chats.values() if row["ZPARTNERNAME"]}
    names |= {text_of(row["ZJID"]): text_of(row["ZPUSHNAME"]) for row in db.select("ZWAPROFILEPUSHNAME", ("ZJID", "ZPUSHNAME")) if text_of(row["ZJID"]) not in names}
    authors = {row["Z_PK"]: text_of(row["ZMEMBERJID"]) for row in db.select("ZWAGROUPMEMBER", ("Z_PK", "ZMEMBERJID"))}
    media = {
        row["Z_PK"]: row
        for row in db.select("ZWAMEDIAITEM", ("Z_PK", "ZMEDIALOCALPATH", "ZFILESIZE", "ZTITLE", "ZVCARDSTRING", "ZLATITUDE", "ZLONGITUDE", "ZVCARDNAME"))
    }
    columns = ("Z_PK", "ZISFROMME", "ZMESSAGETYPE", "ZMESSAGEDATE", "ZSENTDATE", "ZTEXT", "ZFROMJID", "ZTOJID", "ZCHATSESSION", "ZGROUPMEMBER", "ZMEDIAITEM", "ZSTANZAID", "ZSTARRED")
    for row in db.select("ZWAMESSAGE", columns, needed=("ZISFROMME", "ZMESSAGETYPE", "ZMESSAGEDATE", "ZTEXT", "ZCHATSESSION")):
        session = chats.get(row["ZCHATSESSION"], {})
        chat = text_of(session.get("ZCONTACTJID")) or text_of(row["ZFROMJID"] or row["ZTOJID"])
        code = integer(row["ZMESSAGETYPE"])
        kind = IOS_KINDS.get(code if code is not None else -1, "unknown")
        item = media.get(row["ZMEDIAITEM"], {})
        located = kind in ("location", "live-location")
        sent = apple_time(row["ZSENTDATE"])
        author = authors.get(row["ZGROUPMEMBER"], "") if chat.endswith(GROUP) else text_of(row["ZFROMJID"])
        yield _message(
            db, table="ZWAMESSAGE", row_id=row["Z_PK"], time=row["ZMESSAGEDATE"], apple=True, column="ZMESSAGEDATE", from_me=row["ZISFROMME"], chat=chat,
            title=text_of(session.get("ZPARTNERNAME")), author=author, text=text_of(row["ZTEXT"]) or ("" if located else text_of(item.get("ZTITLE"))),
            kind=kind, code=code, message_id=row["ZSTANZAID"], names=names,
            media=filled({"stored_path": item.get("ZMEDIALOCALPATH"), "size": item.get("ZFILESIZE") or None}) if item.get("ZMEDIALOCALPATH") else None,
            place=_place(item.get("ZLATITUDE"), item.get("ZLONGITUDE"), item.get("ZTITLE"), item.get("ZVCARDNAME")) if located else None,
            date_sent_at=sent.iso or None,
        )  # fmt: skip
