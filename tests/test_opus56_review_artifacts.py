"""Collector defects found in the blind re-review of 2026-12-24 (synthetic data only)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.system.wer import normalized_wer_report
from rapidtriage.core.artifact_store import normalized_optional_int
from rapidtriage.core.artifacts import run_artifact_collection
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

# WHY: Python refuses to read an integer of more than 4,300 digits; the JSON format sets no limit.
LONG_NUMBER = "1" * 4301


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()
        self.root = self.tmp / "volume"

    def write(self, relative: str, text: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def rows(self, kind: str) -> list[dict[str, object]]:
        records = self.tmp / "rows.jsonl"
        payload = run_artifact_collection(self.root, kind=kind, records_path=records, use_cache=False)
        self.assertNotEqual(payload["summary"]["collection_status"], "failed-isolated", payload["parser_errors"])
        return [json.loads(line) for line in records.read_text(encoding="utf-8").splitlines()]


class LongNumberTests(TempCase):
    CASES = (
        ("eventlog", "evtx.json", f'[{{"EventID": {LONG_NUMBER}}}]'),
        ("windows-filesystem", "usn.json", f'[{{"Name": "x", "Usn": {LONG_NUMBER}}}]'),
        ("windows-search-index", "windows-search-index.json", f'[{{"System_ItemPathDisplay": "C:\\\\a", "System_Size": {LONG_NUMBER}}}]'),
        ("windows-search-index", "windows-search-index.csv", f"System_ItemPathDisplay,System_Size\nC:\\a,{LONG_NUMBER}\n"),
        ("windows-system", "access.log", f'{{"uri": "/a", "status": {LONG_NUMBER}}}\n'),
    )

    def test_one_file_with_a_long_number_costs_no_other_row(self) -> None:
        build_windows_artifact_fixture(self.root)
        for kind, name, text in self.CASES:
            with self.subTest(kind=kind, name=name):
                before = [row["path"] for row in self.rows(kind)]
                hostile = self.write(f"inetpub/logs/LogFiles/{name}" if name.endswith(".log") else f"Users/Public/{name}", text)
                after = [row["path"] for row in self.rows(kind)]
                hostile.unlink()
                self.assertGreater(len(before), 1)
                self.assertEqual([path for path in after if path in before], before)

    def test_a_mobile_export_the_parser_stops_on_is_named(self) -> None:
        self.write("cellebrite/export-metadata.json", '{"vendor_tool": "Cellebrite UFED"}')
        message = {"body": "hello", "sender": "a", "timestamp": "2024-01-01T00:00:00Z"}
        self.write("cellebrite/messages.jsonl", json.dumps(message) + "\n")
        self.write("cellebrite/messages2.jsonl", json.dumps({**message, "participants": f"[{LONG_NUMBER}]"}) + "\n")
        rows = self.rows("mobile-export")
        read = {Path(str(row["path"])).name for row in rows if row["artifact_type"] != "collection-error"}
        named = {Path(str(row["path"])).name for row in rows if row["artifact_type"] == "collection-error"}
        self.assertIn("messages.jsonl", read)
        self.assertIn("messages2.jsonl", read | named)

    def test_a_size_that_is_no_number_is_left_out(self) -> None:
        for value in (LONG_NUMBER, "²", "12a", "-1"):
            self.assertIsNone(normalized_optional_int(value), value[:10])
        self.assertEqual(normalized_optional_int(" 42 "), 42)


class UnknownZoneTests(TempCase):
    def report(self, event_time: str) -> dict[str, object]:
        path = self.root / "ProgramData/Microsoft/Windows/WER/ReportArchive/AppCrash_x/Report.wer"
        return normalized_wer_report(path, {"EventType": "APPCRASH", "EventTime": event_time}, {}, root=self.root)

    def test_a_crash_report_time_without_an_offset_names_no_zone(self) -> None:
        self.assertEqual(self.report("2024-03-05 23:30:00")["timestamp_timezone"], "local-unknown")
        self.assertEqual(self.report("133541658000000000")["timestamp_timezone"], "UTC")
        self.assertEqual(self.report("")["timestamp_timezone"], "")
        self.assertEqual(self.report(LONG_NUMBER)["timestamp"], "")

    def test_a_remote_control_log_time_names_no_zone(self) -> None:
        self.write(
            "Users/kim/AppData/Roaming/AnyDesk/ad.trace",
            "   info 2024-03-05 23:30:00.123  front  1234  1234  app.session - Accepted session\n",
        )
        rows = [row for row in self.rows("windows-remote-access") if str(row["path"]).endswith("ad.trace")]
        self.assertEqual([row["details"]["timestamp_timezone"] for row in rows if row["details"].get("timestamp")], ["local-unknown"])


if __name__ == "__main__":
    unittest.main()
