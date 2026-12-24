"""The notations a time cell of a mobile or cloud export is written in, each worked out by hand.

10:30 in Seoul (UTC+09:00, no daylight saving) is 01:30 UTC. 1705282200 is 2024-01-15T01:30:00Z.
"""

from __future__ import annotations

import csv
import datetime as dt
import json
import tempfile
import unittest
from email import message_from_bytes
from pathlib import Path

from rapidtriage.artifacts.cloud.activity import (
    normalize_activity,
    normalize_cloud_audit,
)
from rapidtriage.artifacts.cloud.values import cloud_time_fields
from rapidtriage.artifacts.email.message_parts import email_date_to_utc
from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider
from rapidtriage.artifacts.mobile.times import ExportTimes
from rapidtriage.core.mail_decoding import MAIL_POLICY, parse_mail_date
from rapidtriage.core.timeline import TimelineStats
from rapidtriage.core.timeline.artifact_events import extract_artifact_events

INSTANT = "2024-01-15T01:30:00+00:00"
MORNING, EVENING = "2024-01-15T10:30:00", "2024-01-15T22:30:00"

# WHY: format of each cell -> (timestamp, status); an empty status is a UTC instant.
NOTATIONS: dict[str, tuple[str, str]] = {
    # WHY: timestamp format: epoch
    "1705282200": (INSTANT, ""),
    "1705282200.5": ("2024-01-15T01:30:00.500000+00:00", ""),
    "1705282200123": ("2024-01-15T01:30:00.123000+00:00", ""),
    "1705282200123456": ("2024-01-15T01:30:00.123456+00:00", ""),
    # WHY: timestamp format: written offset
    "2024-01-15T01:30:00Z": ("2024-01-15T01:30:00+00:00", ""),
    "2024-01-15 01:30:00 UTC": (INSTANT, ""),
    "2024-01-15 10:30:00 +0900": (INSTANT, ""),
    "2024-01-15 10:30:00 +09:00": (INSTANT, ""),
    "2024/01/15 10:30:00 GMT+9": (INSTANT, ""),
    "1/15/2024 1:30:00 AM(UTC+0)": (INSTANT, ""),
    "1/15/2024 10:30:00 AM +09:00": (INSTANT, ""),
    "15.01.2024 02:30:00 +0100": (INSTANT, ""),
    "Mon, 15 Jan 2024 10:30:00 +0900": (INSTANT, ""),
    "Mon, 15 Jan 2024 10:30:00 +0900 (KST)": (INSTANT, ""),
    "15 Jan 2024 01:30:00 GMT": (INSTANT, ""),
    "Mon, 15 Jan 24 10:30:00 +0900": (INSTANT, ""),
    "Mon Jan 15 01:30:00 +0000 2024": (INSTANT, ""),
    "Mon Jan 15 2024 10:30:00 GMT+0900 (Korean Standard Time)": (INSTANT, ""),
    "Jan 15, 2024, 1:30:00 AM UTC": (INSTANT, ""),
    "January 15, 2024 at 1:30 AM UTC": (INSTANT, ""),
    "Jan 15, 2024, 10:30:00\u202fAM KST": (INSTANT, ""),
    "Jan 14, 2024 8:30:00 PM EST": (INSTANT, ""),
    "2024. 1. 15. 오전 10:30:00 KST": (INSTANT, ""),
    # WHY: timestamp format: twelve-hour clock without a zone
    "Jan 15, 2024 10:30:00 AM": (MORNING, "zone-unrecorded"),
    "Jan 15, 2024 10:30:00 PM": (EVENING, "zone-unrecorded"),
    "Mon, 15 Jan 2024 10:30:00 PM": (EVENING, "zone-unrecorded"),
    "15-Jan-2024 10:30 pm": (EVENING, "zone-unrecorded"),
    "1/15/2024 12:15:00 AM": ("2024-01-15T00:15:00", "zone-unrecorded"),
    "1/15/2024 12:15:00 PM": ("2024-01-15T12:15:00", "zone-unrecorded"),
    "2024-01-15 10:30:00 PM": (EVENING, "zone-unrecorded"),
    "2024. 1. 15. 오후 10:30": (EVENING, "zone-unrecorded"),
    "2024년 1월 15일 월요일 오후 10:30": (EVENING, "zone-unrecorded"),
    # WHY: timestamp format: other wall clocks
    "2024-01-15T10:30:00": (MORNING, "zone-unrecorded"),
    "2024/01/15 10:30": (MORNING, "zone-unrecorded"),
    "15.01.2024 10:30:00": (MORNING, "zone-unrecorded"),
    "15-01-2024 10:30:00": (MORNING, "zone-unrecorded"),
    "15 January 2024 10:30": (MORNING, "zone-unrecorded"),
    "20240115103000": (MORNING, "zone-unrecorded"),
    "202401151030": (MORNING, "zone-unrecorded"),
    # WHY: timestamp format: a zone name with several meanings
    "2024-01-15 10:30:00 CST": (MORNING, "zone-name-unresolved"),
    "15 Jan 2024 10:30:00 IST": (MORNING, "zone-name-unresolved"),
    # WHY: timestamp format: a day
    "2024-01-15": ("2024-01-15", "date-only"),
    "15 Jan 2024": ("2024-01-15", "date-only"),
    "1/15/2024": ("2024-01-15", "date-only"),
    # WHY: timestamp format: no certain time
    "3/5/2024 10:30:00 PM": ("", "day-month-order-unrecorded"),
    "03.05.2024": ("", "day-month-order-unrecorded"),
    "726849000": ("", "epoch-unrecorded"),
    "0": ("", "zero-is-unset"),
    "1/15/2024 22:30:00 PM": ("", "unparsed"),
    "2024-01-15 25:00:00": ("", "unparsed"),
    "2024-02-30 10:30:00": ("", "unparsed"),
    "1/15/2024 10:30(UTC+25)": ("", "unparsed"),
    "10:30:00": ("", "unparsed"),
    "yesterday": ("", "unparsed"),
}


class NotationTests(unittest.TestCase):
    def test_mobile_and_cloud_read_one_notation_alike(self) -> None:
        times = ExportTimes(Path("a.json"))
        for raw, (expected, status) in NOTATIONS.items():
            with self.subTest(raw=raw):
                cell = times.cell(raw)
                cloud = cloud_time_fields(raw)
                self.assertEqual((cell.get("timestamp_status", ""), cloud.get("timestamp_status", ""), cell["timestamp_raw"]), (status, status, raw))
                self.assertEqual("timestamp_timezone" in cell, bool(expected and status))
                if status:
                    self.assertEqual((cell["timestamp"], cloud["timestamp"]), (expected, expected or raw))
                else:  # WHY: an ISO cell keeps its own UTC offset, so the instants are compared
                    found = [dt.datetime.fromisoformat(fields["timestamp"]) for fields in (cell, cloud)]
                    self.assertEqual(found, [dt.datetime.fromisoformat(expected)] * 2)

    def test_an_audit_time_in_the_evening_stays_in_the_evening(self) -> None:
        audit = {"CreationTime": "Jan 15, 2024 10:30:00 PM", "Operation": "FileDeleted", "UserId": "kim@c.com", "Workload": "OneDrive"}
        self.assertEqual(normalize_cloud_audit(audit, source_path="audit.json")["timestamp"], "2024-01-15T22:30:00+00:00")
        activity = normalize_activity({"time": "Jan 15, 2024 10:30:00 PM", "title": "x"})
        self.assertEqual((activity["timestamp"], activity["timestamp_timezone"]), (EVENING, "local-unknown"))

    def test_a_zone_name_that_is_not_utc_is_never_called_utc(self) -> None:
        self.assertEqual(cloud_time_fields("2024-01-15 10:30:00 CST", utc_by_format=True)["timestamp"], MORNING)

    def test_a_cell_that_is_no_certain_time_is_no_event(self) -> None:
        """The timeline knows ``%m/%d/%Y`` of Amcache; a cloud cell with an open day and month must not take it."""
        for raw in ("3/5/2024 10:30:00", "0"):
            details = {"message_text": "hi", **cloud_time_fields(raw)}
            stats = TimelineStats()
            payload = {"kind": "cloud-export", "artifacts": [{"artifact_type": "cloud-message", "path": "m.json", "details": details}]}
            self.assertEqual(extract_artifact_events(payload, Path("a.json"), stats=stats), [])
            self.assertEqual(sum(stats.unparseable.values()), 1)


class MailDateTests(unittest.TestCase):
    def test_a_twelve_hour_clock_is_no_rfc_5322_time(self) -> None:
        """RFC 5322 3.3 has hours 00 to 23 and no meridiem; read as a zone name, PM would leave 10:30 in the morning."""
        for text in ("Mon, 15 Jan 2024 10:30:00 PM", "Mon, 15 Jan 2024 10:30 pm +0900"):
            self.assertIsNone(parse_mail_date(text))
            message = message_from_bytes(f"Date: {text}\r\nSubject: s\r\n\r\nx".encode(), policy=MAIL_POLICY)
            self.assertEqual((str(message["Date"]), email_date_to_utc(str(message["Date"]))), (text, ""))
        self.assertEqual(parse_mail_date("Mon, 15 Jan 2024 22:30:00 +0900"), dt.datetime(2024, 1, 15, 13, 30, tzinfo=dt.timezone.utc))


class ExportRowTests(unittest.TestCase):
    def rows(self, name: str, kind: str, table: list[list[str]]) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "export-metadata.json").write_text(json.dumps({"vendor_tool": "Cellebrite Physical Analyzer"}), encoding="utf-8")
            with (root / name).open("w", newline="", encoding="utf-8") as handle:
                csv.writer(handle).writerows(table)
            return [row.details for row in MobileExportProvider().collect(root) if row.artifact_type == kind]

    def test_an_exact_timestamp_wins_over_the_local_date_and_clock(self) -> None:
        for exact in ("1705282200", "1705282200000", "2024-01-15T01:30:00Z"):
            with self.subTest(exact=exact):
                (call,) = self.rows("Calls.csv", "mobile-call", [["Number", "Call Type", "Timestamp", "Date", "Time"], ["010", "Incoming", exact, "2024-01-15", "10:30:00"]])
                (message,) = self.rows("SMS.csv", "mobile-message", [["From", "Body", "Timestamp", "Date", "Time"], ["010", "hi", exact, "2024-01-15", "10:30:00"]])
                self.assertEqual((call["timestamp"], message["timestamp"]), (INSTANT, INSTANT))
        (call,) = self.rows("Calls.csv", "mobile-call", [["Number", "Call Type", "Timestamp", "Date", "Time"], ["010", "Incoming", "2024-01-15", "2024-01-15", "10:30:00"]])
        self.assertEqual(call["timestamp"], MORNING)

    def test_a_date_column_with_the_whole_time_is_not_lost_to_its_clock(self) -> None:
        (call,) = self.rows("Calls.csv", "mobile-call", [["Number", "Call Type", "Date", "Time"], ["010", "Incoming", "2024-01-15T01:30:00Z", "10:30:00"]])
        self.assertEqual(call["timestamp"], INSTANT)

    def test_an_open_day_beside_a_clock_keeps_both_as_written(self) -> None:
        (call,) = self.rows("Calls.csv", "mobile-call", [["Number", "Call Type", "Date", "Time"], ["010", "Incoming", "3/5/2024", "10:30 PM"]])
        self.assertEqual((call["timestamp"], call["timestamp_raw"], call["timestamp_status"]), ("", "3/5/2024 10:30 PM", "day-month-order-unrecorded"))

    def test_a_message_text_says_nothing_about_day_and_month(self) -> None:
        def messages(*rows: list[str]) -> list[tuple[object, object]]:
            found = self.rows("SMS.csv", "mobile-message", [["From", "Body", "Timestamp"], *rows])
            return [(row["timestamp"], row.get("timestamp_status")) for row in found]

        open_day = ["010", "hi", "3/5/2024 1:30:00 AM(UTC+0)"]
        for text in ("25.12.2023 크리스마스 파티", "25/12/2023", "25/12/2023 10:30"):
            with self.subTest(text=text):
                self.assertEqual(messages(open_day, ["010", text, "3/6/2024 1:30:00 AM(UTC+0)"])[0], ("", "day-month-order-unrecorded"))
                self.assertEqual(messages(open_day, ["010", text, "3/15/2024 1:30:00 AM(UTC+0)"])[0], ("2024-03-05T01:30:00+00:00", None))

    def test_a_mail_style_call_time_keeps_its_instant(self) -> None:
        (call,) = self.rows("Calls.csv", "mobile-call", [["Number", "Timestamp", "Call Type"], ["010", "Mon, 15 Jan 2024 10:32:00 +0900", "Incoming"]])
        self.assertEqual((call["timestamp"], "timestamp_timezone" in call), ("2024-01-15T01:32:00+00:00", False))


if __name__ == "__main__":
    unittest.main()
