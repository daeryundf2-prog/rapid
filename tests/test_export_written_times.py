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
from rapidtriage.artifacts.cloud.provider import CloudExportProvider
from rapidtriage.artifacts.cloud.values import cloud_time_fields
from rapidtriage.artifacts.email.message_parts import email_date_to_utc
from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider
from rapidtriage.artifacts.mobile.times import ExportTimes
from rapidtriage.core.mail_decoding import MAIL_POLICY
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
    "Mon, 15 Jan 2024 10:30:00 +09:00(KST)": (INSTANT, ""),
    "15 Jan 2024 01:30:00 GMT": (INSTANT, ""),
    "Mon, 15 Jan 24 10:30:00 +0900": (INSTANT, ""),
    "Mon Jan 15 01:30:00 +0000 2024": (INSTANT, ""),
    "Mon Jan 15 2024 10:30:00 GMT+0900 (Korean Standard Time)": (INSTANT, ""),
    "Jan 15, 2024, 1:30:00 AM UTC": (INSTANT, ""),
    "January 15, 2024 at 1:30 AM UTC": (INSTANT, ""),
    "Jan 15, 2024, 10:30:00\u202fAM KST": (INSTANT, ""),
    "2024-01-15 09:30:00 +0800 CST": (INSTANT, ""),
    "Mon Jan 15 09:30:00 +0800 CST 2024": (INSTANT, ""),
    "Mon, 15 Jan 2024 09:30:00 +0800 (CST)": (INSTANT, ""),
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
    "Mon Jan 15 10:30:00 CST 2024": (MORNING, "zone-name-unresolved"),
    "Mon, 15 Jan 2024 10:30:00 CST": (MORNING, "zone-name-unresolved"),
    "Jan 15, 2024 10:30:00 PM EST": (EVENING, "zone-name-unresolved"),
    "15 Jan 2024 10:30:00 PDT": (MORNING, "zone-name-unresolved"),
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
    "2024-01-15T10:30:00+09:60": ("", "unparsed"),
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
    def test_a_twelve_hour_clock_keeps_its_half_of_the_day(self) -> None:
        """RFC 5322 3.3 has no meridiem; the standard parser takes PM for a zone name and leaves 10:30 in the morning."""
        for text, expected in (
            ("Wed, 01 May 2024 10:30:00 AM +0900", "2024-05-01T01:30:00+00:00"),
            ("Wed, 01 May 2024 10:30:00 PM +0900", "2024-05-01T13:30:00+00:00"),
            ("Wed, 01 May 2024 12:05 a.m. +0900", "2024-04-30T15:05:00+00:00"),
            ("Wed, 01 May 2024 12:05:00PM +0900", "2024-05-01T03:05:00+00:00"),
            ("Wed, 01 May 2024 10:30:00 PM", "2024-05-01T22:30:00"),
            ("Wed, 01 May 2024 22:30:00 +0900", "2024-05-01T13:30:00+00:00"),
        ):
            with self.subTest(text=text):
                message = message_from_bytes(f"Date: {text}\r\nSubject: s\r\n\r\nx".encode(), policy=MAIL_POLICY)
                self.assertEqual((str(message["Date"]), email_date_to_utc(str(message["Date"]))), (text, expected))

    def test_a_mail_header_with_an_american_zone_name_is_an_instant(self) -> None:
        """RFC 5322 4.3 gives CST in a Date header one meaning, -0600; the same text in an export cell has none."""
        header = "Mon, 15 Jan 2024 10:30:00 CST"
        message = message_from_bytes(f"Date: {header}\r\nSubject: s\r\n\r\nx".encode(), policy=MAIL_POLICY)
        self.assertEqual(email_date_to_utc(str(message["Date"])), "2024-01-15T16:30:00+00:00")
        self.assertEqual(cloud_time_fields(header)["timestamp"], MORNING)


class FileNotationTests(unittest.TestCase):
    """What the time cells of one file say about the notation of the others."""

    def test_a_cloud_day_has_no_midnight(self) -> None:
        for raw, expected in (("20240501", "2024-05-01"), ("5/5/2024", "2024-05-05"), ("2024-5-1", "2024-05-01"), ("2024.5.1", "2024-05-01")):
            with self.subTest(raw=raw):
                cell = cloud_time_fields(raw)
                self.assertEqual((cell["timestamp"], cell["timestamp_status"]), (expected, "date-only"))

    def test_a_leap_second_is_second_59(self) -> None:
        self.assertEqual(cloud_time_fields("Wed, 01 May 2024 10:30:60 +0900")["timestamp"], "2024-05-01T01:30:59+00:00")
        self.assertEqual(cloud_time_fields("2016-12-31T23:59:60Z")["timestamp"], "2016-12-31T23:59:59+00:00")
        self.assertEqual(cloud_time_fields("2024-05-01 10:30:61")["timestamp_status"], "unparsed")

    def test_every_time_column_shows_the_order_and_no_text_column_does(self) -> None:
        for column, expected in (("Modified", "2024-05-01T10:30:00"), ("Read: Date", "2024-05-01T10:30:00"), ("Delivered At", "2024-05-01T10:30:00"),
                                 ("Text", ""), ("Thread", ""), ("Subject", ""), ("Birth Date", "")):  # fmt: skip
            with self.subTest(column=column):
                row = {"timestamp": "5/1/2024 10:30", column: "5/25/2024"}
                self.assertEqual(ExportTimes(Path("a.json"), [row]).cell(row["timestamp"])["timestamp"], expected)

    def test_a_cloud_file_settles_day_and_month_like_a_mobile_one(self) -> None:
        def times(name: str, second: str) -> list[object]:
            rows = [{"CreationTime": date, "UserId": "kim@c.com", "Operation": "FileDeleted", "Workload": "OneDrive"} for date in ("5/1/2024 10:30:00 PM", second)]
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "m365" / "audit" / name
                path.parent.mkdir(parents=True)
                if name.endswith(".csv"):
                    with path.open("w", newline="", encoding="utf-8") as handle:
                        writer = csv.DictWriter(handle, list(rows[0]))
                        writer.writeheader()
                        writer.writerows(rows)
                else:
                    path.write_text(json.dumps(rows), encoding="utf-8")
                found = [record for record in CloudExportProvider().collect(Path(folder)) if record.artifact_type == "cloud-audit"]
                self.assertEqual([record.details["raw"]["CreationTime"] for record in found], [row["CreationTime"] for row in rows])
                return [record.details["timestamp"] for record in found]

        for name in ("audit.csv", "audit.json"):
            with self.subTest(name=name):
                self.assertEqual(times(name, "1/25/2024 10:30:00 PM"), ["2024-05-01T22:30:00+00:00", "2024-01-25T22:30:00+00:00"])
                self.assertEqual(times(name, "25/1/2024 10:30:00 PM"), ["2024-01-05T22:30:00+00:00", "2024-01-25T22:30:00+00:00"])
                self.assertEqual(times(name, "6/1/2024 10:30:00 PM")[0], "5/1/2024 10:30:00 PM")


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
