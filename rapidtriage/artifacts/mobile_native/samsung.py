"""Samsung Messages (``message_content.db``) and the recycle bins of Samsung phones.

Samsung publishes none of these schemas. Tables, columns and codes follow ALEAPP (samsungMessages.py, galleryTrash.py,
SamsungTrash.py); no database of a Samsung phone was at hand here, and the rows say so.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

from ...core.evidence_json import evidence_json
from ...core.models import ArtifactRecord
from .._shared import JSON_READ_ERRORS
from .constants import SAMSUNG_BASIS_KO
from .messages import message_fields
from .reader import Database, distinct, filled, integer, text_of
from .times import unix_time

BOXES = {100: ("incoming", "received"), 101: ("outgoing", "failed"), 102: ("outgoing", "sent")}
KINDS = {10: "SMS", 12: "MMS"}


def samsung_messages(db: Database) -> Iterator[ArtifactRecord]:
    db.require("messages")
    parts: dict[object, list[dict[str, object]]] = defaultdict(list)
    for row in db.select("parts", ("message_id", "text", "content_type", "file_name", "_data"), needed=("message_id", "text", "content_type")):
        parts[row["message_id"]].append(row)
    people = {row["_id"]: row for row in db.select("recipients", ("_id", "address", "cache_name"))}
    members: dict[object, list[str]] = defaultdict(list)
    names: dict[object, list[str]] = defaultdict(list)
    for row in db.select("conversation_recipients", ("conversation_id", "recipient_id")):
        person = people.get(row["recipient_id"], {})
        members[row["conversation_id"]].append(text_of(person.get("address")))
        names[row["conversation_id"]].append(text_of(person.get("cache_name")))
    columns = (
        "_id", "conversation_id", "message_type", "message_box_type", "recipients", "created_timestamp", "sent_timestamp", "is_read",
        "remote_message_uri", "bin_timestamp", "is_spam", "is_bin", "is_locked", "is_hidden", "is_secret", "creator",
    )  # fmt: skip
    for row in db.select("messages", columns, needed=("conversation_id", "message_type", "message_box_type", "recipients", "created_timestamp")):
        box, kind = integer(row["message_box_type"]), integer(row["message_type"])
        direction, state = BOXES.get(box or 0, ("unknown", "unknown"))
        addresses = distinct([text_of(row["recipients"]), *([] if row["recipients"] else members.get(row["conversation_id"], []))])
        content = parts.get(row["_id"], [])
        files = [item for item in content if not text_of(item["content_type"]).startswith("text/")]
        sent, binned = unix_time(row["sent_timestamp"]), unix_time(row["bin_timestamp"])
        yield db.row(
            "mobile-message",
            table="messages",
            row_id=row["_id"] if row["_id"] is not None else row["rowid"],
            time=unix_time(row["created_timestamp"]),
            time_column="created_timestamp",
            time_kind="message",
            **message_fields(
                service=KINDS.get(kind or 0, "삼성 메시지(종류 미확인)"),
                direction=direction,
                text="\n".join(text_of(item["text"]) for item in content if text_of(item["content_type"]).startswith("text/") and item["text"]),
                sender=addresses[0] if direction == "incoming" and len(addresses) == 1 else "",
                recipients=addresses if direction == "outgoing" else (),
                members=addresses,
                conversation_id=row["conversation_id"],
                conversation_title=", ".join(distinct(names.get(row["conversation_id"], []))),
                message_id=row["_id"],
                attachments=[text_of(item["file_name"] or item["_data"]) or text_of(item["content_type"]) for item in files],
            ),
            message_kind="samsung-messages",
            message_state=state,
            message_type_code=kind,
            direction_code=box,
            direction_source="column:message_box_type",
            date_sent_at=sent.iso or None,
            provider_uri=text_of(row["remote_message_uri"]) or None,
            deleted_state="recently-deleted" if integer(row["is_bin"]) else "live",
            deleted_at=binned.iso or None,
            schema_basis_ko=SAMSUNG_BASIS_KO,
            raw_fields=filled({key: row[key] for key in ("is_read", "is_spam", "is_locked", "is_hidden", "is_secret", "creator") if row[key]}),
        )


def samsung_gallery_trash(db: Database) -> Iterator[ArtifactRecord]:
    db.require("trash")
    columns = ("__Title", "__absPath", "__originTitle", "__originPath", "__deleteTime", "__restoreExtra")
    for row in db.select("trash", columns, needed=("__absPath", "__originPath", "__deleteTime")):
        extra = _json(row["__restoreExtra"])
        taken = unix_time(extra.get("__dateTaken"))
        yield _trashed(
            db, "trash", row["rowid"], row["__deleteTime"], "__deleteTime",
            original=text_of(row["__originPath"]), stored=text_of(row["__absPath"]),
            name=text_of(row["__originTitle"] or row["__Title"]),
            captured_at=taken.iso or None, latitude=_degrees(extra.get("latitude")), longitude=_degrees(extra.get("longitude")),
        )  # fmt: skip


def samsung_trash(db: Database) -> Iterator[ArtifactRecord]:
    db.require("trashes")
    columns = ("_id", "_data", "original_path", "_display_name", "title", "_size", "mime_type", "delete_package_name", "date_deleted")
    for row in db.select("trashes", columns, needed=("_data", "original_path", "date_deleted")):
        yield _trashed(
            db, "trashes", row["_id"] if row["_id"] is not None else row["rowid"], row["date_deleted"], "date_deleted",
            original=text_of(row["original_path"]), stored=text_of(row["_data"]), name=text_of(row["_display_name"] or row["title"]),
            mime_type=text_of(row["mime_type"]) or None, size=integer(row["_size"]), deleted_by_app=text_of(row["delete_package_name"]) or None,
        )  # fmt: skip


def _trashed(db: Database, table: str, row_id: object, when: object, column: str, *, original: str, stored: str, name: str, **values: object) -> ArtifactRecord:
    deleted = unix_time(when)
    return db.row(
        "mobile-media",
        table=table,
        row_id=row_id,
        time=deleted,
        time_column=column,
        time_kind="deleted",
        event_type="media",
        media_path=original,
        file_name=name or original.rsplit("/", 1)[-1],
        trash_path=stored,
        trashed_at=deleted.iso or None,
        deleted_state="trashed",
        schema_basis_ko=SAMSUNG_BASIS_KO,
        **values,
    )


def _json(value: object) -> dict[str, object]:
    try:
        parsed = evidence_json(text_of(value)) if value else {}
    except JSON_READ_ERRORS:
        return {}
    return dict(parsed) if isinstance(parsed, dict) else {}


def _degrees(value: object) -> float | None:
    return float(value) if isinstance(value, (int, float)) and value else None
