"""SMS and MMS of the Android telephony provider (``mmssms.db``).

Columns: https://developer.android.com/reference/android/provider/Telephony and AOSP ``MmsSmsDatabaseHelper``.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .constants import MMS_BOXES, SMS_BOXES
from .messages import message_fields
from .reader import Database, distinct, filled, integer, text_of
from .times import unix_time

# WHY: format: PduHeaders: the role of a row in ``addr``
ADDRESS_FROM, ADDRESS_TO, ADDRESS_CC, ADDRESS_BCC = 137, 151, 130, 129
SELF_ADDRESS = "insert-address-token"
MMS_NOTIFICATION = 130
MIB_UTF8 = 106


def android_messages(db: Database) -> Iterator[ArtifactRecord]:
    db.require("sms")
    threads = _threads(db)
    yield from _sms(db, threads)
    yield from _mms(db, threads)
    # WHY: format: Samsung keeps RCS chats and files here; their columns have no public description.
    for table in ("im", "ft", "rcs_im", "rcs_ft"):
        if count := db.count(table):
            db.unread_tables[table] = count


def _threads(db: Database) -> dict[int, list[str]]:
    """Thread id -> addresses of the other side."""
    addresses = {row["_id"]: text_of(row["address"]) for row in db.select("canonical_addresses", ("_id", "address"), needed=("_id", "address"))}
    threads: dict[int, list[str]] = {}
    for row in db.select("threads", ("_id", "recipient_ids"), needed=("_id", "recipient_ids")):
        ids = [integer(part) for part in text_of(row["recipient_ids"]).split()]
        threads[row["_id"]] = distinct([addresses.get(item, "") for item in ids])
    return threads


def _sms(db: Database, threads: dict[int, list[str]]) -> Iterator[ArtifactRecord]:
    columns = (
        "_id", "thread_id", "address", "person", "date", "date_sent", "read", "seen", "status", "type", "subject", "body",
        "service_center", "error_code", "creator", "sub_id", "locked", "deletable", "hidden",
    )  # fmt: skip
    for row in db.select("sms", columns, needed=("_id", "thread_id", "address", "date", "type", "body")):
        code = integer(row["type"])
        direction, state = SMS_BOXES.get(code, ("unknown", "unknown")) if code is not None else ("unknown", "unknown")
        address = text_of(row["address"])
        members = threads.get(row["thread_id"], [])
        sent = unix_time(row["date_sent"])
        yield db.row(
            "mobile-message",
            table="sms",
            row_id=row["_id"] if row["_id"] is not None else row["rowid"],
            time=unix_time(row["date"]),
            time_column="date",
            time_kind="message",
            **message_fields(
                service="SMS",
                direction=direction,
                text=text_of(row["body"]),
                sender=address if direction == "incoming" else "",
                recipients=([address] if address else members) if direction in ("outgoing", "draft") else (),
                members=[address] if address else members,
                conversation_id=row["thread_id"],
                conversation_title=", ".join(members),
                message_id=row["_id"],
            ),
            message_kind="sms",
            provider_uri=f"content://sms/{row['_id']}",
            message_state=state,
            direction_code=code,
            direction_source="column:type (Android Telephony.Sms)",
            date_sent_at=sent.iso or None,
            date_sent_raw=sent.raw,
            read_state=_read_state(row["read"]),
            deleted_state="live",
            raw_fields=filled({key: row[key] for key in ("status", "error_code", "service_center", "creator", "sub_id", "subject", "seen", "locked", "hidden")}),
        )


def _mms(db: Database, threads: dict[int, list[str]]) -> Iterator[ArtifactRecord]:
    if not db.has("pdu"):
        return
    addresses: dict[object, list[tuple[int | None, str]]] = defaultdict(list)
    for row in db.select("addr", ("msg_id", "address", "type"), needed=("msg_id", "address", "type")):
        addresses[row["msg_id"]].append((integer(row["type"]), text_of(row["address"])))
    parts: dict[object, list[dict[str, object]]] = defaultdict(list)
    for row in db.select("part", ("mid", "seq", "ct", "name", "cl", "fn", "text", "_data"), needed=("mid", "ct", "text")):
        parts[row["mid"]].append(row)
    columns = ("_id", "thread_id", "date", "date_sent", "msg_box", "read", "m_id", "sub", "sub_cs", "ct_t", "m_type", "m_size", "creator", "sub_id")
    for row in db.select("pdu", columns, needed=("_id", "thread_id", "date", "msg_box")):
        code = integer(row["msg_box"])
        direction, state = MMS_BOXES.get(code, ("unknown", "unknown")) if code is not None else ("unknown", "unknown")
        people = [(role, address) for role, address in addresses.get(row["_id"], []) if address and address != SELF_ADDRESS]
        sender = next((address for role, address in people if role == ADDRESS_FROM), "")
        recipients = distinct([address for role, address in people if role in (ADDRESS_TO, ADDRESS_CC, ADDRESS_BCC)])
        members = threads.get(row["thread_id"], [])
        subject = _subject(row["sub"], row["sub_cs"])
        texts, attachments, stored = [], [], []
        for part in parts.get(row["_id"], []):
            content_type = text_of(part["ct"])
            if content_type.startswith("text/") and part["text"] is not None:
                texts.append(text_of(part["text"]))
            elif content_type != "application/smil":
                attachments.append(text_of(part["cl"] or part["name"] or part["fn"]) or content_type)
                stored.append(filled({"content_type": content_type, "name": part["name"], "stored_path": part["_data"]}))
        sent = unix_time(row["date_sent"], "s")
        yield db.row(
            "mobile-message",
            table="pdu",
            row_id=row["_id"] if row["_id"] is not None else row["rowid"],
            time=unix_time(row["date"], "s"),
            time_column="date",
            time_kind="message",
            **message_fields(
                service="MMS",
                direction=direction,
                text="\n".join(texts) or subject,
                sender=sender if direction == "incoming" else "",
                # WHY: evidence claim: an incoming MMS names the owner among the recipients, and the store does not say which one that is.
                recipients=(recipients or members) if direction in ("outgoing", "draft") else recipients,
                members=members,
                conversation_id=row["thread_id"],
                conversation_title=", ".join(members),
                message_id=row["_id"],
                attachments=attachments,
            ),
            message_kind="mms",
            provider_uri=f"content://mms/{row['_id']}",
            message_state="not-downloaded" if integer(row["m_type"]) == MMS_NOTIFICATION else state,
            message_subject=subject or None,
            direction_code=code,
            direction_source="column:msg_box (Android Telephony.Mms)",
            date_sent_at=sent.iso or None,
            date_sent_raw=sent.raw,
            read_state=_read_state(row["read"]),
            deleted_state="live",
            attachment_parts=stored or None,
            raw_fields=filled({key: row[key] for key in ("m_id", "ct_t", "m_type", "m_size", "creator", "sub_id")}),
        )


def _subject(value: object, charset: object) -> str:
    """``pdu.sub`` keeps the encoded bytes as Latin-1 characters (AOSP ``PduPersister.toIsoString``)."""
    text = text_of(value)
    if integer(charset) == MIB_UTF8:
        try:
            return text.encode("latin-1").decode("utf-8")
        except UnicodeError:
            return text
    return text


def _read_state(value: object) -> str:
    code = integer(value)
    return "" if code is None else "읽음" if code else "읽지 않음"
