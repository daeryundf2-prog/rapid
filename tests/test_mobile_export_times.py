"""Time cells of vendor exports, computed by hand from the notation of the cell.

Cellebrite reports write ``1/15/2024 1:30:00 AM(UTC+0)``. Telegram Desktop (export_output_json.cpp) writes ``date`` and
``edited`` in local time and ``date_unixtime`` / ``edited_unixtime`` in UTC. 1705282200 is 2024-01-15T01:30:00Z, which is
10:30 in Seoul. Apple's CFAbsoluteTime counts seconds since 2001-01-01, so 726849000 is 2024-01-13T14:30:00Z there.
"""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider
from rapidtriage.artifacts.mobile.times import ExportTimes
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from rapidtriage.core.timeline.times import normalize_event_time

INSTANT = "2024-01-15T01:30:00+00:00"
OPEN = "local-unknown"


class MobileExportTimeTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "export-metadata.json").write_text(json.dumps({"vendor_tool": "Cellebrite Physical Analyzer"}), encoding="utf-8")

    def rows(self, name: str, table: list[list[str]], kind: str) -> list[dict[str, object]]:
        path = self.root / name
        with path.open("w", newline="", encoding="utf-8") as handle:
            csv.writer(handle).writerows(table)
        return [row.details for row in MobileExportProvider().collect(self.root) if row.artifact_type == kind]

    def calls(self, *cells: str) -> list[tuple[object, object]]:
        rows = self.rows("Calls.csv", [["Number", "Timestamp", "Call Type", "Duration"], *(["010", cell, "Incoming", "5"] for cell in cells)], "mobile-call")
        self.assertEqual([row["timestamp_raw"] for row in rows], list(cells))
        return [(row["timestamp"], row.get("timestamp_timezone") or row.get("timestamp_status")) for row in rows]

    def test_a_call_time_keeps_what_the_export_says_about_its_zone(self) -> None:
        self.assertEqual(
            self.calls("2024-01-15 10:30:00", "1/15/2024 1:30:00 AM(UTC+0)", "1/15/2024 10:30:00 AM(UTC+9)", "2024-01-15 07:00:00 (UTC+5:30)", "2024-01-14 20:30:00 UTC-5", "2024-01-15 오전 10:30:00", "1705282200123"),
            [("2024-01-15T10:30:00", OPEN), (INSTANT, None), (INSTANT, None), (INSTANT, None), (INSTANT, None), ("2024-01-15T10:30:00", OPEN), ("2024-01-15T01:30:00.123000+00:00", None)],
        )

    def test_noon_and_midnight(self) -> None:
        self.assertEqual(self.calls("1/15/2024 12:00:00 AM(UTC+0)", "1/15/2024 12:00:00 PM(UTC+0)", "1/15/2024 13:00:00 PM(UTC+0)"), [("2024-01-15T00:00:00+00:00", None), ("2024-01-15T12:00:00+00:00", None), ("", "unparsed")])

    def test_day_and_month_are_read_only_when_the_file_settles_their_order(self) -> None:
        self.assertEqual(self.calls("3/5/2024 1:30:00 AM(UTC+0)"), [("", "day-month-order-unrecorded")])
        self.assertEqual(self.calls("3/5/2024 1:30:00 AM(UTC+0)", "3/15/2024 1:30:00 AM(UTC+0)")[0], ("2024-03-05T01:30:00+00:00", None))
        self.assertEqual(self.calls("03/05/2024 01:30:00(UTC+0)", "15/03/2024 01:30:00(UTC+0)")[0], ("2024-05-03T01:30:00+00:00", None))
        self.assertEqual(self.calls("3/5/2024 1:30(UTC+0)", "3/15/2024 1:30(UTC+0)", "15/3/2024 1:30(UTC+0)")[0], ("", "day-month-order-unrecorded"))
        self.assertEqual(self.calls("5/5/2024 1:30(UTC+0)"), [("2024-05-05T01:30:00+00:00", None)])

    def test_a_value_that_is_no_certain_time_is_none(self) -> None:
        self.assertEqual(self.calls("0", "726849000", "726849000.5", "yesterday", "2/30/2024 1:30:00 AM(UTC+0)"), [("", "zero-is-unset"), ("", "epoch-unrecorded"), ("", "epoch-unrecorded"), ("", "unparsed"), ("", "unparsed")])

    def test_a_cell_that_is_no_time_gives_way_to_the_next_time_column(self) -> None:
        for header, cells, expected, unread in (
            (["Timestamp", "Date"], ["0", "2024-01-15 10:00:00"], "2024-01-15T10:00:00", "0 (zero-is-unset)"),
            (["Timestamp", "Date", "Time"], ["0", "2024-01-15", "10:00:00"], "2024-01-15T10:00:00", "0 (zero-is-unset)"),
            (["Date Unixtime", "Timestamp"], ["0", "2024-01-15T01:30:00Z"], "2024-01-15T01:30:00Z", "0 (zero-is-unset)"),
            (["Timestamp", "Date", "Created"], ["0", "yesterday", "2024-01-15 10:00:00"], "2024-01-15T10:00:00", "0 (zero-is-unset); yesterday (unparsed)"),
            (["Timestamp", "Date"], ["2024-01-15 10:00:00", "0"], "2024-01-15T10:00:00", None),
        ):
            with self.subTest(header=header, cells=cells):
                (row,) = self.rows("Calls.csv", [["Number", "Call Type", *header], ["010", "Incoming", *cells]], "mobile-call")
                self.assertEqual((str(row["timestamp"]).replace("+00:00", "Z"), row.get("timestamp_unread_raw")), (expected, unread))
        (row,) = self.rows("Calls.csv", [["Number", "Call Type", "Timestamp", "Date"], ["010", "Incoming", "0", "yesterday"]], "mobile-call")
        self.assertEqual((row["timestamp"], row["timestamp_raw"], row["timestamp_status"]), ("", "0", "zero-is-unset"))

    def test_a_date_alone_gets_no_clock(self) -> None:
        self.assertEqual(self.calls("2024-01-15", "20240115"), [("2024-01-15", OPEN)] * 2)

    def test_date_and_clock_in_two_columns(self) -> None:
        for header, cells, expected in (
            (["Date", "Time"], ["2024-01-15", "10:30:00"], "2024-01-15T10:30:00"),
            (["Timestamp-Date", "Timestamp-Time"], ["1/15/2024", "1:30:00 AM(UTC+0)"], INSTANT),
            (["Timestamp-Date", "Timestamp-Time"], ["1/15/2024", "1/15/2024 1:30:00 AM(UTC+0)"], INSTANT),
        ):
            with self.subTest(header):
                ((row),) = self.rows("Calls.csv", [["Number", "Call Type", *header], ["010", "Incoming", *cells]], "mobile-call")
                self.assertEqual(row["timestamp"], expected)
                ((row),) = self.rows("Calls.csv", [["From", "Body", *header], ["010", "hi", *cells]], "mobile-message")
                self.assertEqual(row["timestamp"], expected)

    def test_every_row_kind_marks_an_open_zone(self) -> None:
        (location,) = self.rows("a.csv", [["Latitude", "Longitude", "Timestamp"], ["1", "2", "2024-01-15 10:30:00"]], "mobile-location")
        (app,) = self.rows("a.csv", [["Package", "App Name", "Installed"], ["a.b", "x", "2024-01-15 10:30:00"]], "mobile-app")
        self.assertEqual((location["timestamp_timezone"], app["installed_at"], app["installed_at_timezone"]), (OPEN, "2024-01-15T10:30:00", OPEN))

    def test_telegram_times_are_the_exact_ones(self) -> None:
        exact = {"id": 1, "type": "message", "date": "2024-01-15T10:30:00", "date_unixtime": "1705282200", "edited": "2024-01-15T10:32:00", "edited_unixtime": "1705282320", "from": "Kim", "text": "a"}
        local = {key: value for key, value in {**exact, "id": 2}.items() if not key.endswith("unixtime")}
        (self.root / "result.json").write_text(json.dumps({"name": "Lee", "type": "personal_chat", "id": 4, "messages": [exact, local]}), encoding="utf-8")
        first, second = (row.details for row in MobileExportProvider().collect(self.root) if row.artifact_type == "mobile-message")
        self.assertEqual((first["timestamp"], first["edited_at"]), (INSTANT, "2024-01-15T01:32:00+00:00"))
        self.assertEqual((second["timestamp"], second["edited_at"], second["edited_at_timezone"]), ("2024-01-15T10:30:00", "2024-01-15T10:32:00", OPEN))
        edited = next(event for event in iter_artifact_detail_events("mobile-message", first) if event["timestamp_kind"] == "edited")
        self.assertEqual(normalize_event_time(edited["timestamp"], stats=None, event_type="", field_path="", timezone=str(edited["timezone"])), ("2024-01-15T01:32:00+00:00", "UTC", ""))

    def test_the_other_side_of_an_android_text_message_is_kept(self) -> None:
        """Android Telephony.TextBasedSmsColumns: ``address`` is "the address of the other party"."""
        (row,) = self.rows("sms.csv", [["address", "body", "date", "type"], ["+8210", "hi", "1705282200123", "2"]], "mobile-message")
        self.assertEqual((row["counterpart"], row["sender"], row["recipient"]), ("+8210", "", "+8210"))

    def test_the_order_of_dates_is_read_once_per_file(self) -> None:
        class Rows(list):  # type: ignore[type-arg]
            passes = 0

            def __iter__(self):  # type: ignore[no-untyped-def]
                Rows.passes += 1
                return super().__iter__()

        times = ExportTimes(Path("a.csv"), Rows([{"t": "3/15/2024"}]))
        for _ in range(3):
            self.assertEqual(times.cell("3/5/2024 1:30(UTC+0)")["timestamp"], "2024-03-05T01:30:00+00:00")
        self.assertEqual(Rows.passes, 1)


if __name__ == "__main__":
    unittest.main()
