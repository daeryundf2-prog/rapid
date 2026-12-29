from __future__ import annotations

import datetime as dt
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.artifact_sort import (
    NO_VALUE_REASON,
    SortUnsupported,
    build_sort_index,
)
from rapidtriage.api.app.questions import question_answers
from rapidtriage.artifacts import macos
from rapidtriage.core.evidence_display import EvidenceDisplay
from rapidtriage.core.evidence_zone import field_time_zone
from rapidtriage.core.report_items import ReportItem, _fill_file, _fill_record
from rapidtriage.core.silent_failure import build_artifact_gap_checks
from rapidtriage.core.triage_rules.catalog import load_catalog


class _Temp(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)


class SortTests(_Temp):
    def order(self, key: str, *details: dict[str, object]) -> list[int]:
        path = self.root / "records.jsonl"
        path.write_text("".join(json.dumps({"artifact_type": "eventlog-event", "details": row}) + "\n" for row in details), encoding="utf-8")
        return list(build_sort_index(path, key, None).ascending)

    def test_a_time_column_sorts_the_rows_that_keep_their_time_under_another_name(self) -> None:
        rows = (
            {"timestamp": "2015-03-25T15:31:00+00:00"},
            {"event_created_at": "2015-03-24T00:00:00+00:00"},
            {"message": "no time"},
            {"timestamp": "2010-11-20T22:58:31.0000002+00:00"},
            {"event_created_at": "2015-03-24T08:00:00+09:00"},
            {"event_created_at": "", "timestamp": "2010-11-20T22:58:31.0000001+00:00"},
        )
        self.assertEqual(self.order("details.event_created_at", *rows), [5, 3, 4, 1, 0, 2])

    def test_another_column_does_too(self) -> None:
        rows = ({"EventID": 9}, {"event_id": 10}, {"event_id": "8"}, {})
        self.assertEqual(self.order("details.event_id", *rows), [2, 0, 1, 3])

    def test_a_time_in_the_spelling_of_a_camera_sorts_too(self) -> None:
        rows = [{"exif_datetime_original": text} for text in ("2026:04:24 09:30:00", "2019:01:02 03:04:05", "2023:07:08 09:10:11")]
        self.assertEqual(self.order("details.exif_datetime_original", *rows), [1, 2, 0])

    def test_a_list_under_another_name_is_passed_over(self) -> None:
        self.assertEqual(self.order("details.event_id", {"event_id": 2}, {"EventID": [1]}, {"EventID": 1}), [2, 0, 1])

    def test_a_column_without_any_value_says_so(self) -> None:
        with self.assertRaisesRegex(SortUnsupported, NO_VALUE_REASON):
            self.order("details.event_id", {"other": 1}, {})


class EvidenceMeaningTests(_Temp):
    def test_files_that_were_only_seen_are_not_counted_as_runs(self) -> None:
        counts = {"windows-execution": {"shimcache-schema-entry": 567, "amcache-schema-row": 100, "userassist-schema-entry": 3}, "windows-prefetch": {"prefetch-file": 2}}
        answers = {row["id"]: row for row in question_answers(counts, browser=0, deleted=0, documents=0, events=0)}
        self.assertEqual(answers["exec"]["count"], 5)
        self.assertEqual(answers["exec"]["rows"]["types"], ["prefetch-file", "userassist-schema-entry"])

    def test_the_report_calls_a_shimcache_row_a_trace_of_presence(self) -> None:
        row = {"artifact_type": "shimcache-schema-entry", "details": {"executable_path": r"C:\Program Files\a\chrome.exe", "timestamp": "2015-03-14T19:12:39+00:00", "exec_flag": ""}}
        item = ReportItem(citation="", title="SYSTEM", place="", step="artifacts-windows-execution")
        _fill_record(item, row, "artifacts", EvidenceDisplay("", ()), "")
        self.assertEqual((item.title, item.kind), ("chrome.exe", "프로그램 존재 흔적(실행 증거 아님)"))
        self.assertEqual(item.time_label, "파일 수정 시각(실행 시각 아님)")
        self.assertEqual(load_catalog().family_for("bam-schema-entry"), "execution")
        self.assertEqual(load_catalog().family_for("amcache-schema-row"), "amcache")

    def test_the_time_of_the_examined_computers_clock_is_not_taken_for_utc(self) -> None:
        details = {"last_visited_local_at": "2015-03-23T16:27:33.345", "accessed_at": "2015-03-23T20:27:33+00:00"}
        self.assertEqual(field_time_zone("browser-history", details, "last_visited_local_at"), "local-unknown")

    def test_a_file_of_the_recycle_bin_carries_its_old_name(self) -> None:
        folder = self.root / "$Recycle.Bin" / "S-1-5-21-1-2-3-1001"
        (folder / "$RDIR" / "안").mkdir(parents=True)
        original = r"C:\Users\kim\삭제한 비자금 내역.docx"
        deleted = int((dt.datetime(2026, 3, 1, tzinfo=dt.timezone.utc) - dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)).total_seconds()) * 10_000_000
        for name, path in (("$IABC123.docx", original), ("$IDIR", r"C:\업무")):
            (folder / name).write_bytes(b"".join(number.to_bytes(8, "little") for number in (2, 5, deleted)) + (len(path) + 1).to_bytes(4, "little") + f"{path}\0".encode("utf-16-le"))

        def filled(path: Path, row: dict[str, object] | None = None) -> ReportItem:
            item = ReportItem(citation="", title=path.name, place="")
            _fill_file(item, row or {"is_deleted": False}, {}, str(path))
            return item

        item = filled(folder / "$RABC123.docx")
        self.assertEqual((item.title, item.state), ("삭제한 비자금 내역.docx", "삭제하여 휴지통에 있던 파일"))
        self.assertIn(original, " ".join(value for _name, value in item.details))
        self.assertIn("2026-03-01", " ".join(value for _name, value in item.details))
        self.assertEqual(filled(folder / "$RDIR" / "안" / "a.txt").title, "a.txt")
        self.assertIn(r"C:\업무\안\a.txt", " ".join(value for _name, value in filled(folder / "$RDIR" / "안" / "a.txt").details))
        if hasattr(os, "mkfifo"):
            os.mkfifo(folder / "$IXYZ.docx")
        unknown = filled(folder / "$RXYZ.docx")
        self.assertEqual(unknown.title, "$RXYZ.docx")
        self.assertIn("읽지 못함", unknown.state)
        self.assertEqual(filled(self.root / "$RABC123.docx").state, "삭제되지 않은 파일")
        (folder / "$RABC123.docx").write_bytes(b"1234")
        self.assertIn("(5바이트)", filled(folder / "$RABC123.docx").state)
        member = ReportItem(citation="", title="계약서.docx", place="")
        archive = str(folder / "$RABC123.docx")
        _fill_file(member, {"is_deleted": False}, {"item_path": f"{archive}::계약서.docx"}, archive)
        self.assertEqual((member.title, "담고 있는 파일의 원래 위치" in dict(member.details)), ("계약서.docx", True))


class MacBrowserTests(_Temp):
    def test_a_visit_is_a_visit_and_not_a_download(self) -> None:
        path = self.root / "Library/Safari/History.db"
        path.parent.mkdir(parents=True)
        with sqlite3.connect(path) as connection:
            connection.executescript(
                "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);"
                "CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);"
                "INSERT INTO history_items VALUES (1, 'https://safari.example/a');"
                "INSERT INTO history_visits VALUES (1, 1, 721692800, '가'), (2, 1, 721692900, '나');"
            )
        connection.close()
        rows = [record for record in macos.collect_macos_browsers(self.root) if record.artifact_type == "browser-visit"]
        self.assertEqual([(row.details["url"], row.details["title"], row.details["domain"], row.details["timestamp"]) for row in rows],
                         [("https://safari.example/a", "가", "safari.example", "2023-11-14T22:13:20+00:00"), ("https://safari.example/a", "나", "safari.example", "2023-11-14T22:15:00+00:00")])
        counts = {"macos-system": {"macos-browser-history-downloads": 1, "browser-visit": 2}}
        answers = {row["id"]: row for row in question_answers(counts, browser=0, deleted=0, documents=0, events=0)}
        self.assertEqual((answers["download"]["count"], answers["browser"]["count"]), (0, 2))
        self.assertEqual(answers["browser"]["rows"]["kind"], "macos-system")
        for left in ({"macos-browser-history-downloads": 1}, {"macos-browser-history-downloads": 1, "browser-parse-error": 1}):
            old = {row["id"]: row for row in question_answers({"macos-system": left}, browser=0, deleted=0, documents=0, events=0)}
            self.assertEqual((old["browser"]["count"], old["download"]["count"]), (None, None))
            self.assertIn("Mac 방문 기록", old["browser"]["remark"])
        payloads = {"browser": {"summary": {"artifact_count": 0}}, "macos-system": {"summary": {"artifact_type_counts": counts["macos-system"]}}}
        for payload, level in ((payloads, "pass"), ({**payloads, "macos-system": {}}, "warning")):
            checks = build_artifact_gap_checks({"target_counts": {"browser": 1}}, payload)
            self.assertEqual(next(check["level"] for check in checks if check["id"] == "artifact-yield-browser"), level)

    def test_a_history_with_a_damaged_page_is_named(self) -> None:
        path = self.root / "Library/Safari/History.db"
        path.parent.mkdir(parents=True)
        with sqlite3.connect(path) as connection:
            connection.executescript(
                "PRAGMA page_size=512; CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);"
                "CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, note TEXT);"
                "INSERT INTO history_items VALUES (1, 'https://safari.example/a', '제목', 9);"
            )
            connection.executemany("INSERT INTO history_visits VALUES (?, 1, 721692800, ?)", [(number, "x" * 100) for number in range(400)])
        connection.close()
        rows = list(macos.collect_macos_browsers(self.root))
        self.assertEqual([row.details["title"] for row in rows if row.artifact_type == "browser-visit"], ["제목"] * 400)
        data = bytearray(path.read_bytes())
        data[-1024:-512] = b"\xff" * 512
        path.write_bytes(data)
        rows = list(macos.collect_macos_browsers(self.root))
        self.assertEqual(sum(row.artifact_type == "browser-parse-error" for row in rows), 1)


if __name__ == "__main__":
    unittest.main()
