"""Times and header values of mail and calendar rows.

RFC 5545 3.3.5: a DATE-TIME without ``Z`` and TZID is "floating", bound to no zone. Thunderbird calStorageHelpers.sys.mjs:
``event_start`` is microseconds since 1970, ``floating`` (or no zone) makes it a wall clock, flag 8 an all-day event;
calIChangeLog.idl: ``offline_journal`` 4 is a deleted record. RFC 5322 3.3: the zone of a Date header; ``EST`` is -0500.
"""

from __future__ import annotations

import datetime as dt
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.email.provider import EmailArtifactsProvider
from rapidtriage.artifacts.email_clients.provider import EmailClientsProvider
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from rapidtriage.core.triage_rules.email import (
    DateReceivedSkew,
    ExternalBulkAttachments,
    RowView,
)

OPEN = "local-unknown"
EPOCH = dt.datetime(1970, 1, 1)


def micros(*parts: int) -> int:
    return int((dt.datetime(*parts) - EPOCH).total_seconds()) * 1_000_000


class MailAndCalendarValueTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_thunderbird_calendar_times(self) -> None:
        store = self.root / "Users/kim/AppData/Roaming/Thunderbird/Profiles/x.default/calendar-data"
        store.mkdir(parents=True)
        nine, ten = micros(2024, 1, 15, 9), micros(2024, 1, 15, 10)
        day, next_day = micros(2024, 1, 15), micros(2024, 1, 16)
        events = [
            ("floating", nine, ten, "floating", 0, None),
            ("no-zone", nine, ten, None, 0, None),
            ("zoned", nine, ten, "Asia/Seoul", 0, None),
            ("all-day", day, next_day, "floating", 8, None),
            ("midnight", day, micros(2024, 1, 15, 1), "floating", 0, None),
            ("old", micros(1999, 5, 1, 1), micros(1999, 5, 1, 2), "UTC", 0, None),
            ("before-1970", micros(1969, 12, 31, 1), micros(1969, 12, 31, 2), "UTC", 0, None),
            ("deleted", nine, ten, "UTC", 0, 4),
        ]
        with sqlite3.connect(store / "local.sqlite") as connection:
            connection.execute("CREATE TABLE cal_events (cal_id, id, title, event_start, event_end, event_start_tz, event_end_tz, flags, offline_journal)")
            connection.executemany("INSERT INTO cal_events VALUES ('c', ?1, ?1, ?2, ?3, ?4, ?4, ?5, ?6)", events)
        connection.close()
        rows = {row.details["title"]: row.details for row in EmailClientsProvider().collect(self.root) if row.artifact_type == "calendar-event"}
        self.assertEqual(
            {title: (row["start"], row["end"], row.get("start_timezone"), row.get("end_timezone"), row["all_day"]) for title, row in rows.items()},
            {
                "floating": ("2024-01-15T09:00:00", "2024-01-15T10:00:00", OPEN, OPEN, False),
                "no-zone": ("2024-01-15T09:00:00", "2024-01-15T10:00:00", OPEN, OPEN, False),
                "zoned": ("2024-01-15T09:00:00Z", "2024-01-15T10:00:00Z", None, None, False),
                "all-day": ("2024-01-15", "2024-01-16", None, None, True),
                "midnight": ("2024-01-15T00:00:00", "2024-01-15T01:00:00", OPEN, OPEN, False),
                "old": ("1999-05-01T01:00:00Z", "1999-05-01T02:00:00Z", None, None, False),
                "before-1970": ("1969-12-31T01:00:00Z", "1969-12-31T02:00:00Z", None, None, False),
                "deleted": ("2024-01-15T09:00:00Z", "2024-01-15T10:00:00Z", None, None, False),
            },
        )
        self.assertEqual({title for title, row in rows.items() if row.get("deleted_state")}, {"deleted"})

    def test_an_icalendar_time_names_its_open_zone(self) -> None:
        lines = ["BEGIN:VCALENDAR"]
        for name, start, end in (
            ("floating", "DTSTART:20240115T100000", "DTEND;TZID=Asia/Seoul:20240115T110000"),
            ("unknown", "DTSTART;TZID=Mars/Base:20240115T100000", "DTEND:20240115T020000Z"),
            ("day", "DTSTART;VALUE=DATE:20240115", "DTEND;VALUE=DATE:20240116"),
        ):
            lines += ["BEGIN:VEVENT", f"UID:{name}", f"SUMMARY:{name}", start, end, "END:VEVENT"]
        (self.root / "a.ics").write_text("\r\n".join([*lines, "END:VCALENDAR", ""]), encoding="utf-8")
        rows = {row.details["title"]: row.details for row in EmailArtifactsProvider().collect(self.root)}
        self.assertEqual(
            {title: (row["start"], row.get("start_timezone"), row["end"], row.get("end_timezone")) for title, row in rows.items()},
            {
                "floating": ("2024-01-15T10:00:00", OPEN, "2024-01-15T02:00:00Z", None),
                "unknown": ("2024-01-15T10:00:00", OPEN, "2024-01-15T02:00:00Z", None),
                "day": ("2024-01-15", None, "2024-01-16", None),
            },
        )

    def test_mail_header_values(self) -> None:
        dates = {
            "zone": ("15 Jan 24 10:30:00 EST", "2024-01-15T15:30:00+00:00", None),
            "none": ("Mon, 15 Jan 2024 10:30:00", "2024-01-15T10:30:00", OPEN),
            "kst": ("Mon, 15 Jan 2024 10:30:00 KST", "2024-01-15T10:30:00", OPEN),
        }
        for name, (date, _, _) in dates.items():
            (self.root / f"{name}.eml").write_bytes(f"From: a@a.com\r\nTo: b@b.com\r\nBcc: c@c.com\r\nSubject: {name}\r\nDate: {date}\r\n\r\nx\r\n".encode())
        rows = {row.details["subject"]: row.details for row in EmailArtifactsProvider().collect(self.root)}
        self.assertEqual({name: (row["email_thread_profile"]["date_raw"], row["sent_at"], row.get("sent_at_timezone")) for name, row in rows.items()}, dates)
        self.assertEqual({row["bcc"] for row in rows.values()}, {"c@c.com"})
        self.assertEqual({name: row.get("date_timezone") for name, row in rows.items()}, {name: zone for name, (_, _, zone) in dates.items()})

    def test_bulk_attachment_days_apply_the_local_offset_once(self) -> None:
        for zone, flagged in (("+09:00", 2), ("+00:00", 0), ("+09:60", 0)):
            with self.subTest(zone=zone):
                rule = ExternalBulkAttachments({"min_attachments": 2, "tz_offset_hours": 9})
                for index, hour in enumerate((12, 19)):
                    details = {
                        "folder": "Sent", "from": "a@foo.test", "to": "b@bar.test", "attachment_count": 1,
                        "date": f"2024-05-01T{hour}:30:00{zone}", "received": "from x; 3 May 2024 23:00 +0000",
                    }
                    row = RowView(kind="email", collection="artifacts", source_kind="email", index=index,
                                  row={"artifact_type": "email-message", "details": details})
                    rule.apply(row, None)
                    self.assertEqual(DateReceivedSkew().apply(row, None) is not None, zone != "+09:60")
                self.assertEqual(len(list(rule.finalize(None))), flagged)

    def test_a_thunderbird_mail_without_a_zone(self) -> None:
        store = self.root / "Users/kim/AppData/Roaming/Thunderbird/Profiles/x.default/Mail/Local Folders"
        store.mkdir(parents=True)
        (store / "Inbox").write_bytes(b"From - Mon Jan 15 10:30:00 2024\r\nFrom: a@a.com\r\nSubject: s\r\nDate: Mon, 15 Jan 2024 10:30:00\r\n\r\nx\r\n")
        (store / "Inbox.msf").touch()
        (row,) = (row.details for row in EmailClientsProvider().collect(self.root) if row.artifact_type == "email-message")
        self.assertEqual({key: row.get(f"{key}_timezone") for key in ("date", "submit_time", "sent_at", "delivery_time")}, {"date": OPEN, "submit_time": OPEN, "sent_at": OPEN, "delivery_time": None})
        self.assertEqual([event["timestamp"] for event in iter_artifact_detail_events("email-message", row)], ["2024-01-15T10:30:00"])

    def test_a_client_database_past_the_row_cap_says_so(self) -> None:
        profile = self.root / "Users/kim/AppData/Roaming/Thunderbird/Profiles/x.default"
        profile.mkdir(parents=True)
        with sqlite3.connect(profile / "global-messages-db.sqlite") as connection:
            connection.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, headerMessageID, date)")
            connection.executemany("INSERT INTO messages VALUES (?, ?, ?)", [(number, f"{number}@a", micros(1995, 1, 1)) for number in range(1, 4)])
        connection.close()
        for cap, listed, capped in ((2, 2, ["sqlite-row-cap:messages"]), (3, 3, [])):
            with self.subTest(cap), patch("rapidtriage.artifacts.email_clients.provider.MAX_SQLITE_ROWS", cap):
                rows = list(EmailClientsProvider().collect(self.root))
                messages = [row.details for row in rows if row.artifact_type == "email-message"]
                self.assertEqual((len(messages), {row["date"] for row in messages}), (listed, {"1995-01-01T00:00:00Z"}))
                self.assertEqual([row.details["caps_hit"] for row in rows if row.artifact_type == "email-client-profile"], [capped])


if __name__ == "__main__":
    unittest.main()
