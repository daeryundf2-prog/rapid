"""Times at the edge of the calendar: a date in year 9999 or year 1 whose offset moves it past the years 1-9999
``datetime`` can hold, and mail dates with absurd numbers (RFC 5322 3.3: ``year = 4*DIGIT``, no upper bound). One
such value is reported as undated; it never costs its neighbours or the whole folder."""

from __future__ import annotations

import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.cloud.mail import extract_mbox_message_rows
from rapidtriage.artifacts.cloud_sync import epoch_to_iso
from rapidtriage.artifacts.email.message_parts import email_date_to_utc
from rapidtriage.artifacts.email.provider import EmailArtifactsProvider
from rapidtriage.artifacts.email_pst import (
    normalize_readpst_tree,
    parse_ics_time,
    parse_tool_time,
)
from rapidtriage.artifacts.windows.system.sqlite_inventory import (
    normalize_sqlite_time_value,
)
from rapidtriage.artifacts.windows.system.web_logs import normalize_web_log_time
from rapidtriage.artifacts.windows.system.wer import wer_time_to_iso
from rapidtriage.core.analysis.correlated_timeline import normalize_timestamp
from rapidtriage.core.case_db.time_analysis import parse_event_timestamp
from rapidtriage.core.cross_tool.event_logs import evtx_timestamp_identity
from rapidtriage.core.docs import extract_text
from rapidtriage.core.files.scan_filters import FileScanError, parse_modified_bound
from rapidtriage.core.filetime import parse_iso_utc
from rapidtriage.core.rules.values import parse_timestamp
from rapidtriage.core.timeline.stats import TimelineStats
from rapidtriage.core.timeline.times import normalize_event_time
from rapidtriage.core.timeline_export import _assumed_utc_candidates
from rapidtriage.core.triage_rules.base import parse_time
from tests.triage_cases import run_case
from tests.triage_cases.email import message

LAST_NEW_YORK = "Fri, 31 Dec 9999 23:59:59 -0500"
HUGE_YEAR = "Fri, 31 Dec 99999999999999999999 23:59:59 -0500"
HUGE_ZONE = "Tue, 05 Mar 2024 10:00:00 +99999999999999999999"
ISO_EDGES = ("9999-12-31T23:59:59-05:00", "0001-01-01T00:00:00+09:00")


class MailDateTests(unittest.TestCase):
    def collect(self, files: dict[str, bytes]) -> list:
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in files.items():
                (Path(tmp) / name).write_bytes(data)
            return list(EmailArtifactsProvider().collect(Path(tmp)))

    def test_an_out_of_range_date_costs_neither_the_mail_nor_its_folder(self) -> None:
        for date in (LAST_NEW_YORK, HUGE_YEAR, HUGE_ZONE):
            with self.subTest(date=date):
                rows = self.collect(
                    {
                        "a.eml": f"Subject: edge\nDate: {date}\n\nkept body\n".encode(),
                        "b.eml": b"Subject: other\nDate: Tue, 05 Mar 2024 10:00:00 +0900\n\nx\n",
                    }
                )
                self.assertEqual([row.details["subject"] for row in rows], ["edge", "other"])
                self.assertEqual(rows[0].details["body_preview"], "kept body")
                self.assertIn(date.split()[3], rows[0].details["date"])
                self.assertEqual([row.details["email_thread_profile"]["date_utc"] for row in rows], ["", "2024-03-05T01:00:00+00:00"])

    def test_every_mail_date_reader_calls_it_undated(self) -> None:
        for date in (LAST_NEW_YORK, HUGE_YEAR, HUGE_ZONE):
            with self.subTest(date=date):
                self.assertEqual((email_date_to_utc(date), parse_tool_time(date)), ("", ""))
                message = f"From a\nSubject: edge\nDate: {date}\n\nkept body\n".encode()
                self.assertEqual([row["subject"] for row in extract_mbox_message_rows(message)], ["edge"])
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "mbox"
                    path.write_bytes(message + b"\nFrom b\nSubject: next\nDate: Tue, 05 Mar 2024 10:00:00 +0900\n\nx\n")
                    self.assertIn("kept body", extract_text(path, "mbox"))
                    records, counts = normalize_readpst_tree(Path(tmp), base={"source_path": "m.pst"})
                self.assertEqual([record.details["date"] for record in records], ["", "2024-03-05T01:00:00Z"])
                self.assertEqual(counts["errors"], 0)

    def test_bulk_attachment_rule_survives_a_last_day_message(self) -> None:
        """23:00 UTC on the last representable day has no Korean local day (UTC+9)."""
        rule = "email.external_bulk_attachments"
        rows = [
            message(to="x@partner.example.net", attachment_count=1, submit_time="9999-12-31T23:00:00Z", message_id="<edge@x>"),
            message(to="x@partner.example.net", attachment_count=12, submit_time="2024-03-05T01:00:00Z", message_id="<bulk@x>"),
        ]
        flagged, expected, summary = run_case({"rows": rows, "flagged": [1]}, rule)
        self.assertEqual((flagged, summary.get("rule_errors") or {}), (expected, {}))

    def test_calendar_time_past_year_9999_keeps_its_wall_clock(self) -> None:
        """RFC 5545 3.3.5 form 3: 23:59:59 in New York is 04:59:59 UTC of year 10000."""
        event = b"BEGIN:VEVENT\nUID:%d\nDTSTART;TZID=America/New_York:%s\nEND:VEVENT\n"
        rows = self.collect({"a.ics": event % (1, b"99991231T235959") + event % (2, b"20240305T100000")})
        self.assertEqual([row.details["start"] for row in rows], ["9999-12-31T23:59:59", "2024-03-05T15:00:00Z"])
        self.assertEqual([row.details["timezone_status"] for row in rows], ["unconverted", "converted"])
        with mock.patch("zoneinfo.ZoneInfo", side_effect=KeyError("no tzdata")):
            moment, _all_day, _label, status = parse_ics_time("99991231T235959", {"TZID": "America/New_York"})
        self.assertEqual((moment, status), ("9999-12-31T23:59:59", "unconverted"))


class IsoTimeTests(unittest.TestCase):
    def test_readers_report_no_time(self) -> None:
        for value in ISO_EDGES:
            with self.subTest(value=value):
                for reader in (epoch_to_iso, parse_event_timestamp, parse_iso_utc, parse_timestamp, parse_time):
                    self.assertIsNone(reader(value), reader)
                self.assertEqual((wer_time_to_iso(value), normalize_timestamp(value)), ("", ""))
                self.assertEqual(normalize_sqlite_time_value(value), {"iso8601": None, "parse_status": "iso8601-out-of-range"})
                self.assertEqual(normalize_web_log_time({"time": value}), {"raw": value, "iso8601": None, "parse_status": "json-iso8601-out-of-range"})
                self.assertTrue(evtx_timestamp_identity(value))
        self.assertEqual(
            normalize_web_log_time({"time": "31/Dec/9999:23:59:59 -0500"}),
            {"raw": "31/Dec/9999:23:59:59 -0500", "iso8601": None, "parse_status": "apache-nginx-out-of-range"},
        )

    def test_numeric_database_times_are_exact(self) -> None:
        """[MS-DTYP] §2.3.3: FILETIME counts 100 ns; wpndatabase.db ArrivalTime ...3756 ends in .865375, not in a float's .865376."""
        for value, status, text in (
            (133265528858653756, "windows-filetime-100ns", "2023-04-21T12:14:45.865375+00:00"),
            (13326552885865375, "webkit-microseconds", "2023-04-21T12:14:45.865375+00:00"),
            (1682079285865, "unix-milliseconds", "2023-04-21T12:14:45.865000+00:00"),
            (1682079285, "unix-seconds", "2023-04-21T12:14:45+00:00"),
            ("1682079285.5", "unix-seconds", "2023-04-21T12:14:45.500000+00:00"),
        ):
            with self.subTest(value=value):
                self.assertEqual(normalize_sqlite_time_value(value), {"iso8601": text, "parse_status": status})

    def test_a_filter_bound_out_of_range_is_a_filter_error(self) -> None:
        for value in ISO_EDGES:
            with self.subTest(value=value), self.assertRaises(FileScanError):
                parse_modified_bound(value)

    def test_timeline_counts_the_time_instead_of_stopping(self) -> None:
        stats = TimelineStats()
        self.assertIsNone(
            normalize_event_time("9999-12-31T23:59:59", stats=stats, event_type="photo", field_path="exif", timezone="-05:00")
        )
        self.assertEqual(stats.unparseable["exif"], 1)
        self.assertIsNone(_assumed_utc_candidates("9999-12-31T23:59:59", dt.timezone(dt.timedelta(hours=-5))))


if __name__ == "__main__":
    unittest.main()
