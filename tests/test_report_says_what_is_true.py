"""The sentences and labels of a case report that the evidence must bear out."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unicodedata
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.api.app.case_workspace import CaseWorkspace
from rapidtriage.api.app.runops import submission
from rapidtriage.api.app.runops.submission import recorded_case
from rapidtriage.core.audit import write_audit_record
from rapidtriage.core.deliverable_verify import verify_deliverable
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.report_pdf import render_report_pdf
from rapidtriage.core.report_times import short_time, time_cell
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.submission import case_identity
from rapidtriage.core.timeline.time_kinds import time_kind_label
from tests.report_pdf_reader import ReadPdf
from tests.test_case_report_content import SUMMARY, body, facts, item, report


class _Folder(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def event(self, **row: object) -> dict[str, object]:
        """A marked timeline row; the report reads it again from the output."""
        output = self.root / "timeline.json"
        event = {"timestamp": "2026-03-02T07:00:00+00:00", "timezone": "UTC", "event_type": "windows-prefetch", "path": "A.pf", "summary": "A.EXE", **row}
        output.write_text(json.dumps({"events": [event]}), encoding="utf-8")
        return item("A.pf", "", reference={"command": "timeline", "file": str(output), "pointer": "/events/0"},
                    snapshot={"timestamp": event["timestamp"], "time_zone": "UTC"})


class TimeNameTests(_Folder):
    def test_an_event_has_the_name_of_its_own_time(self) -> None:
        for kind, named in (("run-1", "최근 1번째 실행 시각"), ("run-3", "최근 3번째 실행 시각"), ("target-accessed", "대상 접근 시각"), ("ended", "종료 시각")):
            shown = facts(report(self.event(timestamp_kind=kind, details={"artifact_type": "prefetch-file"})).partition("## 2.")[2])
            self.assertIn("2026-03-02 16:00:00 (KST", shown[named], kind)

    def test_merged_times_are_all_named(self) -> None:
        self.assertIn("SI 생성, SI 수정 시각", report(self.event(timestamp_kind="si-created", labels=["si-created", "si-modified"])))
        self.assertEqual(time_kind_label("no-such-kind"), "")

    def test_the_date_of_a_mail_header_is_an_instant(self) -> None:
        self.assertEqual(short_time("Sun, 01 Mar 2026 23:30:00 -0500"), "2026-03-02 13:30:00")
        self.assertIn("2026-03-02 04:30:00 (UTC)", time_cell("Sun, 01 Mar 2026 23:30:00 -0500"))
        self.assertEqual(short_time("Sun, 01 Mar 2026 23:30:00 -0000"), "Sun, 01 Mar 2026 23:30:00 -0000")

    def test_a_date_at_the_end_of_the_calendar_stays_as_it_was_written(self) -> None:
        written = "Fri, 31 Dec 9999 23:59:59 -0900"
        self.assertEqual(short_time(written), written)
        self.assertEqual(short_time("Sat, 01 Jan 0001 10:00:00 +0900"), "Sat, 01 Jan 0001 10:00:00 +0900")

    def test_a_download_says_when_it_ended(self) -> None:
        shown = report(self.event(event_type="artifact-browser-download-ended", timestamp_kind="ended"))
        self.assertIn("다운로드 완료 시각", shown)
        self.assertIn("마지막 실행, 키 마지막 기록 시각", report(self.event(timestamp_kind="last-execution", labels=["last-execution", "last-written"])))

    def test_korean_time_is_claimed_only_for_times_that_have_a_zone(self) -> None:
        wall = {"original_modified_at": "2020-11-16T11:33:50", "original_modified_at_timezone": "local-unknown"}
        zoned, unzoned = item("a.docx", "2020-11-16T11:33:50+00:00"), item("b.docx", "", evidence=wall)
        self.assertNotIn("시간대를 알 수 없는 시각", body(report(zoned)))
        self.assertNotIn("한국 표준시(KST)로 적고", body(report(unzoned)))
        self.assertIn("| 시각 |", body(report(unzoned)))
        both = body(report(zoned, unzoned))
        self.assertIn("한국 표준시(KST)로 적고", both)
        self.assertIn("시간대를 알 수 없는 시각", both)


class ClaimTests(_Folder):
    def test_a_deleted_file_without_content_is_not_called_recovered(self) -> None:
        gone = {"deleted_file": {"original_path": "Users/kim/a.docx"}}
        with_content = item("a.docx", "", evidence=gone)
        name_only = item("b.docx", "", evidence={**gone, "hashes": {}, "unhashed_reason": "content-not-recovered"})
        text = body(report(with_content, name_only, name_only))
        self.assertIn("1건은 삭제된 파일에서 복구한 것", text)
        self.assertIn("2건은 삭제된 파일의 이름과 기록만 남은 것", text)

    def test_an_item_without_a_verdict_is_not_signed_as_reviewed(self) -> None:
        chosen = item("a.docx", "", review={"status": "unreviewed", "include_in_report": True}, reference={"command": "files", "case_db": {"reviewer": "홍길동"}})
        self.assertEqual(facts(body(report(chosen)).partition("### 2.1")[2])["판정"], "판정 기록 없음 (보고서에 넣은 사람: 홍길동)")

    def test_the_count_of_tool_outputs_is_not_printed_as_a_count_of_the_evidence(self) -> None:
        output = self.root / "indicators.json"
        output.write_text(json.dumps({"indicators": [{"type": "domain", "value": "bank.example", "count": 8, "sources": []}]}), encoding="utf-8")
        text = report(item("History", "", reference={"command": "indicators", "file": str(output), "pointer": "/indicators/0"}))
        self.assertIn("bank.example", text)
        self.assertNotIn("8회", text)

    def test_one_content_has_one_number(self) -> None:
        first, again = item("a.docx", ""), item("a.docx", "", note="다른 메모")
        self.assertEqual(facts(report(first))["보고서 번호"], facts(report(first))["보고서 번호"])
        self.assertNotEqual(facts(report(first))["보고서 번호"], facts(report(again))["보고서 번호"])

    def test_other_evidence_has_another_number(self) -> None:
        numbers = {facts(report(summary={**SUMMARY, "root": root, "source": {"path": root}}))["보고서 번호"] for root in ("D:\\a", "D:\\b")}
        self.assertEqual(len(numbers), 2)
        self.assertIn("D-000000000000 비자금.txt", report(item("D-000000000000 비자금.txt", "")))

    def test_the_pdf_shows_a_name_that_macos_wrote_in_single_letters(self) -> None:
        self.assertIn("한글.txt", ReadPdf(render_report_pdf(f"- {unicodedata.normalize('NFD', '한글')}.txt\n")).text)

    def test_the_pdf_names_a_character_that_it_cannot_show(self) -> None:
        self.assertIn("사진[U+1F4F7].txt", ReadPdf(render_report_pdf("- 사진📷.txt\n")).text)
        self.assertNotIn("[U+", ReadPdf(render_report_pdf("- 메모 ★ 漢字 é.txt\n")).text)


class HandOverTests(_Folder):
    def test_another_computer_knows_the_case_from_the_result_folder(self) -> None:
        self.assertEqual(recorded_case(self.root).details, {})
        (self.root / "processing-snapshot.json").write_text(json.dumps({
            "case": {"case_number": "2026형제1", "name": "합성 사건", "examiner": "홍길동", "requester": ""},
            "evidence": {"evidence_number": "증1", "display_name": "PC"},
        }), encoding="utf-8")
        found = recorded_case(self.root)
        self.assertEqual(found.details, {"case_number": "2026형제1", "case_name": "합성 사건", "investigator": "홍길동"})
        self.assertEqual(case_identity(found.details, found.evidence),
                         {"case_number": "2026형제1", "case_name": "합성 사건", "evidence_number": "증1", "evidence_name": "PC"})

    def test_a_held_list_of_cases_does_not_hold_up_an_export(self) -> None:
        snapshot = {"case": {"case_number": "기록된 번호"}, "evidence": {}}
        (self.root / "processing-snapshot.json").write_text(json.dumps(snapshot), encoding="utf-8")
        store = RunJobStore(state_path=self.root / "state" / "runs.json")
        workspace = CaseWorkspace(store)
        workspace.intake.create_case(case_id="case-1", fields={"case_number": "1"}, case_root="", actor="kim")
        store.case_intake = workspace.reader
        job = SimpleNamespace(summary={"output_dir": str(self.root)})
        with (
            patch.object(submission, "served_run_output_dir", return_value=self.root),
            closing(sqlite3.connect(workspace.path(), isolation_level=None)) as holder,
        ):
            holder.execute("PRAGMA locking_mode=EXCLUSIVE")
            holder.execute("BEGIN EXCLUSIVE")
            holder.execute("CREATE TABLE held (x)")
            with self.assertRaises(sqlite3.OperationalError):
                workspace.reader().get_snapshot("r1")
            self.assertEqual(submission.case_of_run(store, "r1", job).details, {"case_number": "기록된 번호"})

    def test_a_report_on_its_own_is_unverifiable_and_not_failed(self) -> None:
        for name, content in (("보고서.pdf", b"%PDF-1.7"), ("목록.xlsx", b"PK\x03\x04"), ("제출.json", b'{"command": "submission-manifest"}')):
            target = self.root / name
            target.write_bytes(content)
            found = verify_deliverable(target)
            self.assertEqual((found["verdict"], found["counts"]["unverified"]), ("incomplete", 1), name)


    def test_the_hash_record_of_a_report_is_checked(self) -> None:
        written = self.root / "보고서.pdf"
        written.write_bytes(b"%PDF-1.7 a")
        record = self.root / "보고서.audit.pdf"
        write_audit_record(record, command="case-report", output_files=[("pdf", written)])
        self.assertEqual(verify_deliverable(record)["verdict"], "passed")
        written.write_bytes(b"%PDF-1.7 b")
        self.assertEqual(verify_deliverable(record)["verdict"], "failed")


class WholeEvidenceTests(_Folder):
    def test_the_full_mode_reads_what_lies_beside_the_user_folders(self) -> None:
        for name in ("Users/lee/Documents/일기.txt", "업무 자료/비자금 계좌.txt"):
            path = self.root / "ev" / name
            path.parent.mkdir(parents=True)
            path.write_text("비자금", encoding="utf-8")
        summary = run_triage_mode(self.root / "ev", mode="seizure", output_dir=self.root / "out")
        docs = json.loads(Path(summary["outputs"]["docs"]).read_text(encoding="utf-8"))
        self.assertEqual({Path(row["path"]).name for row in docs["candidates"]}, {"일기.txt", "비자금 계좌.txt"})


if __name__ == "__main__":
    unittest.main()
