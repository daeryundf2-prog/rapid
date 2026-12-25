"""Contacts of the Android contacts provider (``contacts2.db``), one row per raw contact."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .android_calls import call_rows
from .reader import Database, distinct, filled, integer, text_of
from .times import unix_time

ITEM = "vnd.android.cursor.item/"
PHONE, EMAIL, ORGANIZATION, NOTE, NAME = (
    ITEM + name for name in ("phone_v2", "email_v2", "organization", "note", "name")
)
SKIPPED = {ITEM + name for name in ("photo", "group_membership", "identity")}


def android_contacts(db: Database) -> Iterator[ArtifactRecord]:
    db.require("raw_contacts", "data", "mimetypes")
    mimetypes = {row["_id"]: text_of(row["mimetype"]) for row in db.select("mimetypes", ("_id", "mimetype"))}
    accounts = {
        row["_id"]: (text_of(row["account_name"]), text_of(row["account_type"]))
        for row in db.select("accounts", ("_id", "account_name", "account_type"))
    }
    updated = {
        row["_id"]: unix_time(row["contact_last_updated_timestamp"])
        for row in db.select("contacts", ("_id", "contact_last_updated_timestamp"))
    }
    values: dict[object, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for row in db.select("data", ("raw_contact_id", "mimetype_id", "data1"), needed=("raw_contact_id", "mimetype_id", "data1")):
        mimetype = mimetypes.get(row["mimetype_id"], "")
        if mimetype not in SKIPPED and row["data1"] not in (None, ""):
            values[row["raw_contact_id"]][mimetype].append(text_of(row["data1"], 2_000))
    columns = ("_id", "contact_id", "account_id", "account_name", "account_type", "display_name", "deleted", "times_contacted", "last_time_contacted", "starred")
    for row in db.select("raw_contacts", columns, needed=("_id", "contact_id", "display_name", "deleted")):
        data = values.get(row["_id"], {})
        account_name, account_type = accounts.get(row["account_id"], (text_of(row["account_name"]), text_of(row["account_type"])))
        phones, emails = distinct(data.get(PHONE, [])), distinct(data.get(EMAIL, []))
        contacted = unix_time(row["last_time_contacted"])
        changed = updated.get(row["contact_id"])
        yield db.row(
            "mobile-contact",
            table="raw_contacts",
            row_id=row["_id"] if row["_id"] is not None else row["rowid"],
            event_type="contact",
            contact_id="" if row["contact_id"] is None else str(row["contact_id"]),
            contact_name=text_of(row["display_name"]) or next(iter(data.get(NAME, [])), ""),
            phone_number=phones[0] if phones else "",
            phone_numbers=phones,
            email=emails[0] if emails else "",
            emails=emails,
            organization=", ".join(distinct(data.get(ORGANIZATION, []))),
            note="\n".join(data.get(NOTE, [])) or None,
            account_name=account_name,
            account_type=account_type,
            last_contacted_at=contacted.iso or None,
            contact_updated_at=changed.iso if changed and changed.iso else None,
            deleted_state="deleted" if integer(row["deleted"]) else "live",
            other_values={
                kind.removeprefix(ITEM): distinct(items)[:20]
                for kind, items in data.items()
                if kind not in (PHONE, EMAIL, ORGANIZATION, NOTE, NAME)
            }
            or None,
            risk_flags=["contact-identity"] if phones or emails else [],
            raw_fields=filled({key: row[key] for key in ("times_contacted", "starred")}),
        )
    for row in db.select("deleted_contacts", ("contact_id", "contact_deleted_timestamp")):
        yield db.row(
            "mobile-contact",
            table="deleted_contacts",
            row_id=row["rowid"],
            time=unix_time(row["contact_deleted_timestamp"]),
            time_column="contact_deleted_timestamp",
            time_kind="deleted",
            event_type="contact",
            contact_id="" if row["contact_id"] is None else str(row["contact_id"]),
            contact_name="",
            deleted_state="deleted",
            limitation_ko="지워진 연락처의 번호와 시각만 남아 있고 이름·전화번호는 이 표에 없습니다.",
        )
    # WHY: format: Android 6 and earlier keep the call log in this database.
    if db.count("calls"):
        yield from call_rows(db, "calls")
