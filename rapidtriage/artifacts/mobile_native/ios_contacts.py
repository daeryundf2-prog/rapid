"""Contacts of iOS (``AddressBook.sqlitedb``)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

from ...core.models import ArtifactRecord
from .reader import Database, distinct, filled, text_of
from .times import apple_time

PHONE, EMAIL, ADDRESS, URL = 3, 4, 5, 22


def ios_contacts(db: Database) -> Iterator[ArtifactRecord]:
    db.require("ABPerson", "ABMultiValue")
    parts: dict[object, list[str]] = defaultdict(list)
    for row in db.select("ABMultiValueEntry", ("parent_id", "value")):
        parts[row["parent_id"]].append(text_of(row["value"]))
    values: dict[object, dict[object, list[str]]] = defaultdict(lambda: defaultdict(list))
    for row in db.select("ABMultiValue", ("UID", "record_id", "property", "value"), needed=("record_id", "property", "value")):
        value = text_of(row["value"]) or ", ".join(distinct(parts.get(row["UID"], [])))
        if value:
            values[row["record_id"]][row["property"]].append(value)
    columns = (
        "First", "Middle", "Last", "Nickname", "DisplayName", "Organization", "Department", "JobTitle", "Note", "Birthday",
        "CreationDate", "ModificationDate", "StoreID",
    )  # fmt: skip
    for row in db.select("ABPerson", columns, needed=("First", "Last")):
        data = values.get(row["rowid"], {})
        phones, emails = distinct(data.get(PHONE, [])), distinct(data.get(EMAIL, []))
        name = " ".join(part for part in (text_of(row[key]) for key in ("First", "Middle", "Last")) if part)
        modified, birthday = apple_time(row["ModificationDate"]), apple_time(row["Birthday"])
        yield db.row(
            "mobile-contact",
            table="ABPerson",
            row_id=row["rowid"],
            time=apple_time(row["CreationDate"]),
            time_column="CreationDate",
            time_kind="created",
            event_type="contact",
            contact_id=str(row["rowid"]),
            contact_name=name or text_of(row["DisplayName"]) or text_of(row["Organization"]) or text_of(row["Nickname"]),
            phone_number=phones[0] if phones else "",
            phone_numbers=phones,
            email=emails[0] if emails else "",
            emails=emails,
            organization=text_of(row["Organization"]),
            nickname=text_of(row["Nickname"]) or None,
            note=text_of(row["Note"], 8_000) or None,
            birthday=birthday.iso[:10] or None,
            contact_updated_at=modified.iso or None,
            deleted_state="live",
            other_values={
                {ADDRESS: "address", URL: "url"}.get(kind, f"property-{kind}"): distinct(items)[:20]
                for kind, items in data.items()
                if kind not in (PHONE, EMAIL)
            }
            or None,
            risk_flags=["contact-identity"] if phones or emails else [],
            raw_fields=filled({key: row[key] for key in ("Department", "JobTitle", "StoreID")}),
        )
