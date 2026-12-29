"""D26 practitioner review: submission of review marks, generated sources and hand-off.

- Item 1: review marks saved through the case-DB review path (the V2 review
  board) with "include in report" reach the default case report (MD, HTML,
  DOCX, PDF), the submission manifest and the reviewer bundle; the review
  counts, the manifest and the report agree. A mark the submission cannot
  carry stops the report and the bundle with a Korean reason naming it,
  never a report with the item silently missing.
- Item 2: the alternate bookmark path (``/bookmarks``) accepts the product's
  own EventLog and timeline JSON, including a run with skipped tasks
  (``inputs_partial``); every generated bookmark source validates against
  its schema.
- Item 3: ``run --replay-audit`` carries the original run's review decisions
  (case-DB marks and case-JSON bookmarks: status, tags, note, report flag)
  into the replay, checking each row's content, and the audit links the
  original image (``--source-image``) by SHA-256.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import struct
import tempfile
import unittest
import unittest.mock
import zipfile
from contextlib import closing, nullcontext, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.cli import main
from rapidtriage.core import review_carryover
from rapidtriage.core.artifact_store import ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES
from rapidtriage.core.case import (
    CASE_SOURCE_SCHEMAS,
    CaseBookmarkError,
    load_source_payload,
    source_row_sha256,
)
from rapidtriage.core.case_db import CaseDatabase, update_case_tag
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, run_case_id
from rapidtriage.core.schema_validation import load_schema, validate
from rapidtriage.core.submission import build_submission_manifest
from tests.test_d16_ntfs_usb import HiveWriter, Key, storage, usb
from tests.test_parser_quality_eventlog import Event, EvtxWriter, filetime, u32, wstr
from tests.test_parser_quality_prefetch_lnk import (
    build_lnk,
    build_scca,
    link_info_local,
)

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

if HAS_FASTAPI:
    from rapidtriage.core.jobs import RunJobStore
    from tests.report_pdf_reader import ReadPdf
from tests.test_rapidtriage_api import api_test_client

# The review skipped the two messenger tasks: the timeline then carries inputs_partial.
RUN_ARGS = ["--mode", "fraud", "--skip-task", "kakaotalk-windows", "--skip-task", "kakaotalk-macos"]

# (artifact kind, row index, note) — the review's ten report items.
NOTES = [
    ("eventlog", 0, "로컬 대화형 로그온. ROLE-A, 15:01 KST, 4624 유형 2, 활성 레코드 81."),
    ("eventlog", 1, "원격 대화형 로그온. ROLE-B, 15:08 KST, 4624 유형 10, 활성 레코드 82."),
    ("eventlog", 3, "복원 후보. ROLE-B 레코드 51은 슬랙에서 검출됐다."),
    ("windows-registry", 11, "USB 저장장치 Flash26, VID 1234, PID 0026, 인스턴스 UNIT26."),
    ("windows-prefetch", 0, "EDITOR.EXE 실행 흔적. Prefetch 카운트 1."),
    ("windows-prefetch", 2, "VIEWER.EXE 실행 흔적. Prefetch 카운트 1."),
    ("recent-files", 0, "최근 바로가기 대상 draft.txt, 대상 접근 필드 15:16 KST."),
    ("windows-filesystem", 0, "draft.txt 휴지통 이동 기록, 대응 본문 6바이트."),
    ("windows-filesystem", 1, "missing.txt 휴지통 이동 기록, 대응 본문 없음."),
    ("eventlog", 2, "보안 감사 로그 지우기 이벤트 1102, 활성 레코드 83."),
]


def _when(minute: int) -> datetime:
    return datetime(2026, 11, 20, 6, minute, tzinfo=timezone.utc)


def _event(record_id: int, minute: int, logon_type: int | None = None) -> Event:
    if logon_type is None:
        data = [("SubjectUserName", wstr("ROLE-A"))]
    else:
        data = [
            ("TargetUserName", wstr("ROLE-A" if logon_type == 2 else "ROLE-B")),
            ("TargetLogonId", wstr("0x21" if logon_type == 2 else "0x22")),
            ("LogonType", u32(logon_type)),
            ("IpAddress", wstr("-" if logon_type == 2 else "192.0.2.26")),
        ]
    return Event(
        record_id=record_id,
        event_id=1102 if logon_type is None else 4624,
        provider="Microsoft-Windows-Eventlog" if logon_type is None else "Microsoft-Windows-Security-Auditing",
        channel="Security",
        computer="SYNTHETIC",
        when=filetime(_when(minute)),
        data=data,
    )


def d26_selection() -> dict[str, bytes]:
    """The review's ten selected files (synthetic Windows triage set)."""
    writer = EvtxWriter()
    writer.build_chunk([_event(81, 1, 2), _event(82, 8, 10), _event(83, 25)], slack=[_event(51, 0, 10)])
    files = {"Windows/System32/winevt/Logs/Security.evtx": writer.file_bytes()}
    hive = Key("ROOT")
    hive.path("Select").value("Current", 4, (1).to_bytes(4, "little"))
    usb(hive, 1, "0026", "UNIT26", 26)
    storage(hive, 1, "Flash26", "UNIT26", 26)
    files["Windows/System32/config/SYSTEM"] = HiveWriter().build(hive)
    files["Windows/INF/setupapi.dev.log"] = (
        b">>>  [Device Install - USB\\VID_1234&PID_0026\\UNIT26]\r\n"
        b">>>  2026/11/20 15:10:00.000: Section start\r\n"
        b"<<<  [2026/11/20 15:10:01.000: Section end]\r\n<<<  [Exit Status(0x00000000)]\r\n"
    )
    for name, minute in (("EDITOR", 12), ("VIEWER", 14)):
        exe = name + ".EXE"
        files[f"Windows/Prefetch/{exe}-00000026.pf"] = build_scca(
            executable=exe, paths=["\\TOOLS\\" + exe], run_times=[_when(minute)], run_count_c8=1
        )
    for name, minute in (("draft.txt", 16), ("ledger.txt", 18)):
        link = link_info_local(26, "D26", "C:\\docs\\" + name, "")
        files["Users/ROLE-A/AppData/Roaming/Microsoft/Windows/Recent/" + name + ".lnk"] = build_lnk(
            link, created=_when(0), accessed=_when(minute), modified=_when(5)
        )
    recycle = "$Recycle.Bin/S-1-5-21-1-2-3-1001/"
    for code, name, size, minute in (("000026", "draft.txt", 6, 21), ("000027", "missing.txt", 40, 23)):
        original = ("C:\\docs\\" + name + "\0").encode("utf-16le")
        files[recycle + "$I" + code + ".txt"] = struct.pack("<QQQI", 2, size, filetime(_when(minute)), len(original) // 2) + original
    files[recycle + "$R000026.txt"] = b"draft\n"
    return files


def write_selection(root: Path) -> None:
    for relative, blob in d26_selection().items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)


def run_cli(*args: str) -> int:
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return main(["run", *args])


def import_and_mark(client, output_dir: Path) -> tuple[str, dict[str, str]]:
    """Import a run and save the ten review marks through the case-DB path."""
    response = client.post("/api/runs/import", json={"output_dir": str(output_dir)})
    assert response.status_code in (200, 201), response.text
    run_id = response.json().get("run_id") or response.json()["run"]["run_id"]
    counts = client.get(f"/api/runs/{run_id}/review-counts").json()
    handle = {"database": counts["database"], "case_id": counts["case_id"]}
    for number, (kind, index, note) in enumerate(NOTES, start=1):
        response = client.post(
            "/api/case-db/review-batch",
            json={
                **handle,
                "run_id": run_id,
                "targets": [{"collection": "artifacts", "kind": kind, "locator": f"/artifacts/{index}"}],
                "add_tags": ["북마크"],
                "note": note,
                "reviewer": "ROLE-EXAMINER",
                "status": "needs-review" if number == 3 else "relevant",
                "include_in_report": True,
            },
        )
        assert response.status_code == 200 and response.json()["updated_count"] == 1, response.text
    return run_id, handle


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class ReviewMarkSubmissionTests(unittest.TestCase):
    """Item 1: the ten marked rows reach every default submission output."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        base = Path(cls.temp.name)
        cls.selected = base / "selected"
        write_selection(cls.selected)
        cls.output_dir = base / "run"
        assert run_cli(str(cls.selected), "--output-dir", str(cls.output_dir), *RUN_ARGS) == 0
        cls.client = api_test_client(RunJobStore(), case_db_roots=[cls.temp.name])
        cls.run_id, cls.handle = import_and_mark(cls.client, cls.output_dir)
        cls.base = f"/api/runs/{cls.run_id}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client.close()
        cls.temp.cleanup()

    def test_counts_manifest_report_and_bundle_carry_every_marked_row(self) -> None:
        counts = self.client.get(f"{self.base}/review-counts").json()
        self.assertEqual(counts["report_candidates"], 10)

        manifest = self.client.get(f"{self.base}/submission-manifest").json()
        self.assertEqual(manifest["summary"]["report_candidate_count"], 10)
        self.assertEqual(manifest["summary"]["hashed_item_count"], 10)
        self.assertEqual(manifest["summary"]["missing_count"], 0)
        self.assertEqual(manifest["skipped"], [])
        validate(manifest, load_schema("submission-manifest.schema.json"))
        notes = sorted(item["note"] for item in manifest["items"])
        self.assertEqual(notes, sorted(note for _kind, _index, note in NOTES))
        # Each item cites its case-DB mark and the exact output row.
        for item in manifest["items"]:
            self.assertTrue(item["reference"]["case_db"]["citation_id"])
            self.assertRegex(item["reference"]["row_sha256"], "^[0-9a-f]{64}$")
        evtx = [item for item in manifest["items"] if item["evidence"]["name"] == "Security.evtx"]
        self.assertEqual(len(evtx), 4)

        response = self.client.post(f"{self.base}/case-report", json={"case_number": "D26", "investigator": "ROLE-EXAMINER"})
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        markdown = payload["markdown"]
        self.assertIn("| 표시한 항목 수(북마크·판정·보고서 포함) | 10건 |", markdown)
        self.assertIn("| 보고서 포함 항목 수 | 10건 |", markdown)
        self.assertIn("| 해시 산출 항목 수 | 10건 |", markdown)
        html = Path(payload["exports"]["html"]).read_text(encoding="utf-8")
        with zipfile.ZipFile(payload["exports"]["docx"]) as archive:
            docx = archive.read("word/document.xml").decode("utf-8")
        pdf = ReadPdf(Path(payload["exports"]["pdf"]).read_bytes()).text
        for _kind, _index, note in NOTES:
            self.assertEqual(markdown.count(note), 1, note)
            self.assertEqual(html.count(note), 1, note)
            self.assertEqual(docx.count(note), 1, note)
            self.assertIn(note[:8], pdf, note)

        bundle = self.client.post(f"{self.base}/reviewer-bundle", json={})
        self.assertEqual(bundle.status_code, 200, bundle.text)
        bundle_manifest = json.loads(Path(bundle.json()["outputs"]["manifest"]).read_text(encoding="utf-8"))
        self.assertEqual(bundle_manifest["summary"]["hashed_item_count"], 10)
        bundle_report = Path(bundle.json()["outputs"]["report"]).read_text(encoding="utf-8")
        for _kind, _index, note in NOTES:
            self.assertEqual(bundle_report.count(note), 1, note)
        self.assertEqual(self.client.get(f"{self.base}/reviewer-bundle/file").status_code, 200)

    def test_a_record_of_a_folder_is_in_the_report_and_a_missing_file_stops_it(self) -> None:
        # WHY: row 5 of the event log output is a logon session, whose path is the evidence folder itself.
        mark = {
            **self.handle,
            "run_id": self.run_id,
            "targets": [{"collection": "artifacts", "kind": "eventlog", "locator": "/artifacts/5"}],
            "note": "세션 행",
            "status": "relevant",
            "include_in_report": True,
        }
        self.assertEqual(self.client.post("/api/case-db/review-batch", json=mark).status_code, 200)
        try:
            manifest = self.client.get(f"{self.base}/submission-manifest").json()
            validate(manifest, load_schema("submission-manifest.schema.json"))
            summary = manifest["summary"]
            self.assertEqual((summary["report_candidate_count"], summary["missing_count"], summary["folder_item_count"]), (11, 0, 1))
            (folder,) = [item for item in manifest["items"] if item["note"] == "세션 행"]
            self.assertEqual((folder["evidence"]["entry_type"], folder["evidence"]["hashes"]), ("folder", {}))
            report = self.client.post(f"{self.base}/case-report", json={})
            self.assertEqual(report.status_code, 200, report.text)
            self.assertIn("세션 행", report.text)
            self.assertIn("폴더 기록이라 해시를 계산할 내용이 없음", report.text)
            self.assertEqual(self.client.post(f"{self.base}/reviewer-bundle", json={}).status_code, 200)

            source = Path(next(item for item in manifest["items"] if item["evidence"]["hashes"])["evidence"]["path"])
            gone = sum(item["evidence"]["path"] == str(source) for item in manifest["items"])
            away = source.with_name("moved-away")
            source.rename(away)
            try:
                for name in ("case-report", "reviewer-bundle"):
                    refused = self.client.post(f"{self.base}/{name}", json={})
                    self.assertEqual(refused.status_code, 409, refused.text)
                    self.assertIn(f"11건 중 {gone}건", refused.json()["detail"])
                    self.assertIn("파일이 아니거나 없음", refused.json()["detail"])
            finally:
                away.rename(source)
        finally:
            mark.update(include_in_report=False, note="", status="unreviewed")
            self.assertEqual(self.client.post("/api/case-db/review-batch", json=mark).status_code, 200)
        self.assertEqual(self.client.post(f"{self.base}/case-report", json={}).status_code, 200)

    def test_alternate_bookmark_path_accepts_generated_eventlog_and_timeline_rows(self) -> None:
        # Item 2: the run skipped two tasks, so the timeline carries inputs_partial.
        timeline = json.loads((self.output_dir / "rapidtriage-timeline.json").read_text(encoding="utf-8"))
        self.assertTrue(timeline["inputs_partial"])
        live = self.client.post(
            f"{self.base}/bookmarks",
            json={"source": "artifacts:eventlog", "pointer": "/artifacts/0", "note": "원본 이벤트", "bookmark_id": "D26-EVT"},
        )
        self.assertEqual(live.status_code, 200, live.text)
        recovered_index = next(
            index for index, event in enumerate(timeline["events"]) if event["event_type"] == "eventlog-recovery-candidate"
        )
        recovered = self.client.post(
            f"{self.base}/bookmarks",
            json={"source": "timeline", "pointer": f"/events/{recovered_index}", "note": "복원 후보", "bookmark_id": "D26-TL"},
        )
        self.assertEqual(recovered.status_code, 200, recovered.text)
        bookmarks = {item["bookmark_id"]: item for item in recovered.json()["case"]["bookmarks"]}
        self.assertEqual(bookmarks["D26-EVT"]["snapshot"]["record_state"], "live")
        self.assertEqual(set(bookmarks), {"D26-EVT", "D26-TL"})
        case_path = Path(recovered.json()["case_path"])
        try:
            validate(json.loads(case_path.read_text(encoding="utf-8")), load_schema("case.schema.json"))
        finally:
            case_path.unlink()

    def test_schema_refusal_is_korean_with_row_position_and_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            timeline = json.loads((self.output_dir / "rapidtriage-timeline.json").read_text(encoding="utf-8"))
            timeline["events"][2]["unknown_field"] = 1
            source = Path(temp) / "timeline.json"
            source.write_text(json.dumps(timeline), encoding="utf-8")
            with self.assertRaises(CaseBookmarkError) as refused:
                load_source_payload(source)
        message = str(refused.exception)
        self.assertIn("출력 스키마 검증에 실패해 저장하지 않았습니다", message)
        self.assertIn("events 행 2번 ($.events[2])", message)
        self.assertIn("스키마에 정의되지 않은 필드 — unexpected property 'unknown_field'", message)


class ExtraRowReMatchTests(unittest.TestCase):
    """#34's submission re-check re-matches a moved row in the extra row arrays too."""

    def test_inventory_bookmark_pointer_is_corrected_after_the_output_shifts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            evidence = base / "evidence.txt"
            evidence.write_text("synthetic", encoding="utf-8")
            row = {"path": str(evidence), "name": "evidence.txt", "size": 9}
            files_json = base / "files.json"
            files_json.write_text(json.dumps({"command": "files", "candidates": [], "inventory": [{"path": "a"}, row]}), encoding="utf-8")
            bookmark = {
                "bookmark_id": "INV-1",
                "summary": "evidence.txt",
                "note": "inventory row",
                "review": {"status": "relevant", "include_in_report": True},
                "reference": {
                    "command": "files",
                    "file": str(files_json),
                    "pointer": "/inventory/1",
                    "stable_key": "k",
                    "row_sha256": source_row_sha256(row),
                },
                "snapshot": {"path": str(evidence)},
            }
            # The output is regenerated with one more inventory row before it.
            files_json.write_text(
                json.dumps({"command": "files", "candidates": [], "inventory": [{"path": "a"}, {"path": "b"}, row]})
            , encoding="utf-8")
            manifest = build_submission_manifest({"bookmarks": [bookmark]}, allowed_roots=[base])
        self.assertEqual(manifest["summary"]["missing_count"], 0)
        reference = manifest["items"][0]["reference"]
        self.assertEqual(reference["pointer"], "/inventory/2")
        self.assertEqual(reference["row_verification"]["status"], "pointer-corrected")


class EvidenceModifiedTimeLabelTests(unittest.TestCase):
    """The submitted file's mtime is labelled by what the stat'd file is (copy or original)."""

    def _evidence(self, row_times: dict[str, object] | None) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            evidence = base / "copy.txt"
            evidence.write_text("synthetic", encoding="utf-8")
            bookmark: dict[str, object] = {
                "bookmark_id": "TIME-1",
                "summary": "copy.txt",
                "review": {"status": "relevant", "include_in_report": True},
                "snapshot": {"path": str(evidence)},
            }
            if row_times is not None:
                row = {"path": str(evidence), "name": "copy.txt", "size": 9, **row_times}
                files_json = base / "files.json"
                files_json.write_text(json.dumps({"command": "files", "candidates": [row]}), encoding="utf-8")
                bookmark["reference"] = {
                    "command": "files",
                    "file": str(files_json),
                    "pointer": "/candidates/0",
                    "row_sha256": source_row_sha256(row),
                }
            manifest = build_submission_manifest({"bookmarks": [bookmark]}, allowed_roots=[base])
        self.assertEqual(manifest["summary"]["missing_count"], 0)
        return manifest["items"][0]["evidence"]

    def test_acquisition_copy_is_labelled_as_copy_with_the_recorded_original_time(self) -> None:
        evidence = self._evidence(
            {
                "time_origin": "listing",
                "modified_at_origin": "listing",
                "modified_at": "2020-01-02T03:04:05+00:00",
                "fs_modified_at": "2020-01-02T03:04:05+00:00",
                "source_file_mtime": "2026-12-01T00:00:00+00:00",
            }
        )
        self.assertEqual(evidence["modified_at_subject"], "acquisition-copy")
        self.assertEqual(evidence["modified_at_label"], "수집 사본 파일 수정 시각(원본 아님)")
        self.assertEqual(evidence["original_modified_at"], "2020-01-02T03:04:05+00:00")
        self.assertEqual(evidence["original_modified_at_origin"], "listing")
        self.assertEqual(evidence["modified_at_source"], "fresh-stat-st_mtime_ns")

    def test_acquisition_copy_without_recorded_original_time(self) -> None:
        evidence = self._evidence({"time_origin": "acquisition-copy", "modified_at_origin": "acquisition-copy"})
        self.assertEqual(evidence["modified_at_subject"], "acquisition-copy")
        self.assertIsNone(evidence["original_modified_at"])
        self.assertIsNone(evidence["original_modified_at_origin"])

    def test_live_filesystem_row_is_labelled_as_original(self) -> None:
        evidence = self._evidence(
            {"time_origin": "filesystem", "modified_at_origin": "filesystem", "fs_modified_at": "2021-05-06T07:08:09+00:00"}
        )
        self.assertEqual(evidence["modified_at_subject"], "original-filesystem")
        self.assertEqual(evidence["modified_at_label"], "원본 파일 수정 시각(제출 시 확인)")
        self.assertEqual(evidence["original_modified_at"], "2021-05-06T07:08:09+00:00")
        self.assertEqual(evidence["original_modified_at_origin"], "filesystem")

    def test_bookmark_without_a_verified_row_is_unrecorded(self) -> None:
        evidence = self._evidence(None)
        self.assertEqual(evidence["modified_at_subject"], "unrecorded")
        self.assertEqual(evidence["modified_at_label"], "파일 수정 시각(제출 시 확인, 원본·사본 여부 기록 없음)")
        self.assertIsNone(evidence["original_modified_at"])


class GeneratedSourceSchemaTests(unittest.TestCase):
    def test_every_generated_bookmark_source_validates_against_its_schema(self) -> None:
        # Skipped provider tasks (inputs_partial), then skipped stage tasks (plan_status).
        stage_skips = ["--skip-task", "docs", "--skip-task", "files", "--skip-task", "timeline", "--skip-task", "indicators"]
        for label, extra in (("provider-skips", []), ("stage-skips", stage_skips)):
            with self.subTest(run=label), tempfile.TemporaryDirectory() as temp:
                base = Path(temp)
                write_selection(base / "selected")
                output_dir = base / "run"
                self.assertEqual(run_cli(str(base / "selected"), "--output-dir", str(output_dir), *RUN_ARGS, *extra), 0)
                checked = set()
                for path in sorted(output_dir.rglob("*.json")):
                    try:
                        payload = json.loads(path.read_text(encoding="utf-8"))
                    except ValueError:
                        continue
                    command = payload.get("command") if isinstance(payload, dict) else None
                    if command in CASE_SOURCE_SCHEMAS:
                        with self.subTest(run=label, output=path.name):
                            validate(payload, load_schema(CASE_SOURCE_SCHEMAS[command]))
                        checked.add(path.name)
                self.assertTrue(
                    {"rapidtriage-artifacts-eventlog.json", "rapidtriage-timeline.json", "rapidtriage-indicators.json"} <= checked
                )
                manifest = json.loads((output_dir / "rapidtriage-manifest.json").read_text(encoding="utf-8"))
                self.assertTrue(manifest["inputs_partial"])
                validate(manifest, load_schema("manifest.schema.json"))
                if extra:
                    timeline = json.loads((output_dir / "rapidtriage-timeline.json").read_text(encoding="utf-8"))
                    self.assertEqual(timeline["plan_status"], "skipped")


class ReplayVerdictProvenanceTests(unittest.TestCase):
    def test_tag_rename_carries_the_original_verdict_and_a_separate_history_event(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            selection = base / "selection"
            selection.mkdir()
            (selection / "sample.txt").write_text("synthetic text", encoding="utf-8")
            files_json = json.dumps(run_files_scan(selection, inventory_all_files=True))

            def make_run(output: Path) -> tuple[CaseDatabase, dict[str, object]]:
                output.mkdir()
                files_path = output / "rapidtriage-files.json"
                files_path.write_text(files_json, encoding="utf-8")
                summary_path = output / "rapidtriage-run-summary.json"
                summary = {"root": str(selection), "outputs": {"files": str(files_path), "summary": str(summary_path)}}
                summary_path.write_text(json.dumps(summary), encoding="utf-8")
                database = CaseDatabase(output / CASE_DB_FILE_NAME)
                database.import_run_output(summary, case_id=run_case_id(output), hash_files=False)
                return database, summary

            original = base / "original"
            source, _ = make_run(original)
            case_id = run_case_id(original)
            with source.connect() as connection:
                target_id = str(connection.execute("SELECT id FROM file_record").fetchone()[0])
            verdict_time = "2025-01-01T10:00:00+00:00"
            with unittest.mock.patch("rapidtriage.core.case_db.database.review_marks.now_iso", return_value=verdict_time):
                source.mark_review(case_id=case_id, target_type="file_record", target_id=target_id,
                                   status="relevant", tags=["first"], reviewer="reviewer-a")
            with source.write_transaction() as connection:
                tag_id = connection.execute("SELECT id FROM case_tag WHERE name = 'first'").fetchone()[0]
                update_case_tag(connection, case_id, tag_id, name="renamed", actor="reviewer-b")

            for legacy in (False, True):
                with self.subTest(legacy=legacy):
                    if legacy:
                        # A read-only source predating the verdict columns still has the append-only history.
                        with source.connect() as connection:
                            connection.execute("ALTER TABLE review_mark DROP COLUMN status_by")
                            connection.execute("ALTER TABLE review_mark DROP COLUMN status_at")
                    replay = base / ("legacy-replay" if legacy else "replay")
                    destination, summary = make_run(replay)
                    record = review_carryover.carry_review_decisions(
                        original_output=original, recorded_output_dir=str(original), recorded_root=str(selection),
                        replay_output=replay, replay_summary=summary,
                    )
                    self.assertEqual(record["summary"]["case_db_marks"], {"found": 1, "carried": 1, "not_carried": 0})
                    with destination.connect() as connection:
                        mark = connection.execute(
                            "SELECT reviewer, status, status_by, status_at, tags_json, target_id FROM review_mark"
                        ).fetchone()
                        self.assertEqual(tuple(mark[:4]), ("reviewer-b", "relevant", "reviewer-a", verdict_time))
                        self.assertEqual(json.loads(mark[4]), ["renamed"])
                        (history,) = connection.execute("SELECT kind, actor, changed_at FROM review_mark_history")
                        self.assertEqual(tuple(history[:2]), ("carry", "rapidtriage-replay"))
                        self.assertNotEqual(history[2], verdict_time)
                        (audit,) = connection.execute("SELECT actor, timestamp FROM audit_event WHERE action = 'review.carried'")
                        self.assertEqual(tuple(audit), tuple(history[1:]))
                    # Undoing a later verdict must still identify the author of the verdict being restored.
                    target = {"target_type": "file_record", "target_id": mark[5]}
                    changed = destination.mark_review(case_id=run_case_id(replay), **target, status="excluded", reviewer="reviewer-c")
                    destination.mark_reviews_batch(
                        case_id=run_case_id(replay), reviewer="reviewer-c",
                        targets=[{**target, "undo_of_version": changed["version"]}],
                    )
                    with destination.connect() as connection:
                        (undo,) = connection.execute(
                            "SELECT restored_reviewer, restored_at FROM review_mark_history WHERE kind = 'undo'"
                        )
                        self.assertEqual(tuple(undo), ("reviewer-a", verdict_time))


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class ReplayHandOffTests(unittest.TestCase):
    """Item 3: a replay from the audit carries the review decisions and the image link."""

    def test_replay_carries_review_decisions_and_verifies_source_image(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            image = base / "D26.img"
            image.write_bytes(b"D26 synthetic container\0" * 512)
            image_sha256 = hashlib.sha256(image.read_bytes()).hexdigest()
            selected = base / "A" / "selected"
            write_selection(selected)
            original = base / "A" / "run"
            self.assertEqual(
                run_cli(str(selected), "--output-dir", str(original), "--source-image", str(image), *RUN_ARGS), 0
            )
            audit_path = original / "rapidtriage-run-audit.json"
            audit = json.loads(audit_path.read_text(encoding="utf-8"))
            self.assertEqual(audit["provenance"]["options"]["source_image"]["sha256"], image_sha256)
            self.assertEqual(audit["provenance"]["options"]["source_image"]["path"], str(image.resolve()))

            client = api_test_client(RunJobStore(), case_db_roots=[temp])
            with client:
                run_id, _handle = import_and_mark(client, original)
                bookmark = client.post(
                    f"/api/runs/{run_id}/bookmarks",
                    json={"source": "timeline", "pointer": "/events/0", "note": "타임라인 첫 행", "include_in_report": True},
                )
                self.assertEqual(bookmark.status_code, 200, bookmark.text)

            # The colleague: another root for the selection, the image moved.
            colleague = base / "colleague"
            shutil.copytree(selected, colleague / "selected")
            moved_image = colleague / "D26.img"
            shutil.copyfile(image, moved_image)
            replay = colleague / "run"
            with self.assertRaises(SystemExit):
                # The recorded image path still exists but a tampered copy must stop the replay.
                tampered = colleague / "tampered.img"
                tampered.write_bytes(image.read_bytes()[:-1] + b"X")
                run_cli(
                    str(colleague / "selected"), "--replay-audit", str(audit_path),
                    "--source-image", str(tampered), "--output-dir", str(replay),
                )
            self.assertFalse(replay.exists())
            self.assertEqual(
                run_cli(
                    str(colleague / "selected"), "--replay-audit", str(audit_path),
                    "--source-image", str(moved_image), "--output-dir", str(replay),
                ),
                0,
            )
            replay_audit = json.loads((replay / "rapidtriage-run-audit.json").read_text(encoding="utf-8"))
            self.assertEqual(replay_audit["provenance"]["options"]["source_image"]["sha256"], image_sha256)
            self.assertEqual(replay_audit["provenance"]["options"]["source_image"]["path"], str(moved_image.resolve()))
            self.assertEqual(replay_audit["provenance"]["options"]["replay_of"]["output_dir"], str(original.resolve()))

            carryover = json.loads((replay / "rapidtriage-review-carryover.json").read_text(encoding="utf-8"))
            self.assertEqual(carryover["summary"]["case_db_marks"], {"found": 10, "carried": 10, "not_carried": 0})
            self.assertEqual(carryover["summary"]["case_bookmarks"], {"found": 1, "carried": 1, "not_carried": 0})

            with closing(sqlite3.connect(replay / "rapidtriage-case.db")) as connection:
                rows = connection.execute(
                    "SELECT note, status, include_in_report, tags_json FROM review_mark WHERE include_in_report = 1"
                ).fetchall()
            self.assertEqual(sorted(row[0] for row in rows), sorted(note for _kind, _index, note in NOTES))
            self.assertEqual(sum(1 for row in rows if row[1] == "needs-review"), 1)
            self.assertTrue(all("북마크" in json.loads(row[3]) for row in rows))
            case_payload = json.loads((replay / "rapidtriage-case.json").read_text(encoding="utf-8"))
            self.assertEqual([item["note"] for item in case_payload["bookmarks"]], ["타임라인 첫 행"])
            self.assertTrue(case_payload["bookmarks"][0]["reference"]["file"].startswith(str(replay.resolve())))

            client = api_test_client(RunJobStore(), case_db_roots=[temp])
            with client:
                response = client.post("/api/runs/import", json={"output_dir": str(replay)})
                replay_id = response.json().get("run_id") or response.json()["run"]["run_id"]
                report = client.post(f"/api/runs/{replay_id}/case-report", json={})
                self.assertEqual(report.status_code, 200, report.text)
                for note in [*(note for _kind, _index, note in NOTES), "타임라인 첫 행"]:
                    self.assertEqual(report.json()["markdown"].count(note), 1, note)

    def test_replay_on_another_native_engine_carries_review_decisions(self) -> None:
        # Which engine decoded a row is provenance, not content (artifact ids leave it out too):
        # the colleague's installation decodes EVTX and registry hives with another engine.
        def engine_keys(output: Path, kind: str) -> dict[int, dict[str, object]]:
            path = output / "artifacts" / f"rapidtriage-artifacts-{kind}.jsonl"
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            return {
                index: {key: value for key, value in row["details"].items() if key.startswith(ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES)}
                for index, row in enumerate(rows)
            }

        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            write_selection(base / "selected")
            original = base / "run"
            with unittest.mock.patch.dict(os.environ, {"RAPIDTRIAGE_EVTX_ENGINE": "rust", "RAPIDTRIAGE_REGISTRY_ENGINE": "rust"}):
                self.assertEqual(run_cli(str(base / "selected"), "--output-dir", str(original), *RUN_ARGS), 0)
            # The rows that name their engine: the eventlog-file row and the registry-hive row.
            targets = [
                {"collection": "artifacts", "kind": kind, "locator": f"/artifacts/{index}"}
                for kind in ("eventlog", "windows-registry")
                for index, keys in engine_keys(original, kind).items()
                if keys
            ]
            self.assertEqual(len(targets), 2)
            client = api_test_client(RunJobStore(), case_db_roots=[temp])
            with client:
                response = client.post("/api/runs/import", json={"output_dir": str(original)})
                run_id = response.json().get("run_id") or response.json()["run"]["run_id"]
                counts = client.get(f"/api/runs/{run_id}/review-counts").json()
                response = client.post(
                    "/api/case-db/review-batch",
                    json={"database": counts["database"], "case_id": counts["case_id"], "run_id": run_id, "targets": targets,
                          "note": "엔진 출처가 붙은 행", "reviewer": "ROLE-EXAMINER", "status": "relevant"},
                )
                self.assertEqual(response.json().get("updated_count"), 2, response.text)

            replay = base / "replay"
            with unittest.mock.patch.dict(os.environ, {"RAPIDTRIAGE_EVTX_ENGINE": "python", "RAPIDTRIAGE_REGISTRY_ENGINE": "python"}):
                self.assertEqual(
                    run_cli(str(base / "selected"), "--replay-audit", str(original / "rapidtriage-run-audit.json"),
                            "--output-dir", str(replay)),
                    0,
                )
            for target in targets:
                index = int(target["locator"].rsplit("/", 1)[1])
                # Same row, other engine keys (Rust requested, built or not, vs Python pinned: none).
                self.assertNotEqual(engine_keys(original, target["kind"])[index], engine_keys(replay, target["kind"])[index])
            carryover = json.loads((replay / "rapidtriage-review-carryover.json").read_text(encoding="utf-8"))
            self.assertEqual(
                carryover["summary"]["case_db_marks"], {"found": 2, "carried": 2, "not_carried": 0}, carryover["case_db_marks"]
            )

    def test_carry_match_leaves_out_only_the_row_engine_keys(self) -> None:
        # Only the engine keys of the row's details (where artifact ids leave them out) are
        # provenance; an evidence value nested deeper keeps counting whatever its name.
        rows = review_carryover._Rows(Path("/out"), "/out", "/root")
        row = {
            "artifact_type": "eventlog-event",
            "details": {"native_evtx_engine": "rust", "native_evtx_engine_requested": "auto", "data": {"native_evtx_engine_mode": "on"}},
        }
        other_engine = {**row, "details": {**row["details"], "native_evtx_engine": "python", "native_evtx_engine_requested": "python"}}
        self.assertEqual(rows.identity(row), rows.identity(other_engine))
        other_value = {**row, "details": {**row["details"], "data": {"native_evtx_engine_mode": "off"}}}
        self.assertNotEqual(rows.identity(row), rows.identity(other_value))

    def test_carry_match_tolerates_event_provenance_keys_only_when_the_original_lacks_them(self) -> None:
        rows = review_carryover._Rows(Path("/out"), "/out", "/root")
        before = {"artifact_type": "eventlog-event", "details": {"event_id": "4624", "timestamp": "2025-05-27T01:51:29+00:00"}}
        after = {**before, "details": {**before["details"], "timestamp_source": "System/TimeCreated"}}
        self.assertEqual(rows.identity(after, like=before), rows.identity(before))
        # WHY: A recorded timestamp source is part of row identity when both rows supply it.
        self.assertNotEqual(rows.identity({**before, "details": {**before["details"], "timestamp_source": "record-header"}}, like=after),
                            rows.identity(after))
        # WHY: Only the known provenance additions may be ignored when matching older row identities.
        other = {**before, "details": {**before["details"], "logon_type": "10"}}
        self.assertNotEqual(rows.identity(other, like=before), rows.identity(before))

    def test_carry_match_tolerates_added_evtx_header_time_keys_for_triage_and_detection_rows(self) -> None:
        rows = review_carryover._Rows(Path("/out"), "/out", "/root")
        ticks = 133927842890000000
        shared = {"timestamp": "2025-05-27T01:51:29+00:00", "timestamp_source": "record-header", "evtx_record_offset": 4096}
        event_before = {"artifact_type": "eventlog-event", "details": {**shared, "timestamp_filetime": ticks}}
        event_after = {**event_before, "details": {**event_before["details"], "record_header_filetime": ticks}}
        detection_before = {"artifact_type": "eventlog-detection", "details": dict(shared)}
        detection_after = {
            **detection_before, "details": {**shared, "timestamp_filetime": ticks, "record_header_filetime": ticks},
        }
        for before, after in ((event_before, event_after), (detection_before, detection_after)):
            self.assertEqual(rows.identity(after, like=before), rows.identity(before))
            # WHY: A header timestamp recorded by both runs is row identity and must still agree.
            recorded = {**before, "details": {**before["details"], "record_header_filetime": ticks}}
            changed = {**after, "details": {**after["details"], "record_header_filetime": ticks + 1}}
            self.assertNotEqual(rows.identity(changed, like=recorded), rows.identity(recorded))

    def test_replay_of_an_audit_written_before_the_event_provenance_keys_carries_review_decisions(self) -> None:
        # WHY: Recreate the pre-provenance audit schema to verify that adding EVTX System fields
        # does not invalidate earlier review decisions for unchanged evidence.
        from rapidtriage.artifacts.windows import eventlog

        build_detection = eventlog.build_builtin_detection_record

        def detection_before(record, rule):
            built = build_detection(record, rule)
            for key in review_carryover.ADDED_PROVENANCE_DETAIL_KEYS:
                built.details.pop(key, None)
            return built

        def eventlog_rows(output: Path) -> list[dict[str, object]]:
            # WHY: Expand the type profiles so row identity sees the constant fields that replay sees.
            rows = review_carryover._Rows(output, str(output), "")
            return [row for _index, row in rows.iter_rows(output / "artifacts" / "rapidtriage-artifacts-eventlog.json", "artifacts")]

        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            write_selection(base / "selected")
            original = base / "run"
            with unittest.mock.patch.object(
                eventlog.triage_projection, "EVENTLOG_TRIAGE_IDENTITY_KEYS",
                tuple(key for key in eventlog.EVENTLOG_TRIAGE_IDENTITY_KEYS if key != "timestamp_source"),
            ), unittest.mock.patch.object(eventlog.detections, "build_builtin_detection_record", detection_before):
                self.assertEqual(run_cli(str(base / "selected"), "--output-dir", str(original), *RUN_ARGS), 0)
            client = api_test_client(RunJobStore(), case_db_roots=[temp])
            with client:
                import_and_mark(client, original)
            replay = base / "replay"
            self.assertEqual(
                run_cli(str(base / "selected"), "--replay-audit", str(original / "rapidtriage-run-audit.json"),
                        "--output-dir", str(replay)),
                0,
            )
            for _kind, index, _note in (note for note in NOTES if note[0] == "eventlog"):
                self.assertNotIn("timestamp_source", eventlog_rows(original)[index]["details"])
                self.assertIn("timestamp_source", eventlog_rows(replay)[index]["details"])
            carryover = json.loads((replay / "rapidtriage-review-carryover.json").read_text(encoding="utf-8"))
            self.assertEqual(
                carryover["summary"]["case_db_marks"], {"found": 10, "carried": 10, "not_carried": 0}, carryover["case_db_marks"]
            )

    def test_replay_carries_same_partial_evtx_after_display_time_correction(self) -> None:
        self._assert_replay_carries_same_partial_evtx_after_display_time_correction("triage")

    def test_replay_carries_full_detail_partial_evtx_after_display_time_correction(self) -> None:
        self._assert_replay_carries_same_partial_evtx_after_display_time_correction("full")

    def test_replay_carries_decoded_evtx_after_header_provenance_correction(self) -> None:
        self._assert_replay_carries_same_partial_evtx_after_display_time_correction("full", header_only=True)

    def _assert_replay_carries_same_partial_evtx_after_display_time_correction(
        self, detail: str, *, header_only: bool = False,
    ) -> None:
        from rapidtriage.artifacts.windows import eventlog
        from tests import test_parser_quality_eventlog as fixture

        normalize = eventlog.normalize_event_details
        build_detection = eventlog.build_builtin_detection_record
        build_record = eventlog.event_record
        system_tree = fixture.system_tree
        replay_time = _when(2).isoformat()
        legacy_time = replay_time if header_only else _when(1).isoformat()

        def no_system_time(event_data):
            tree = system_tree(event_data)
            system = tree.children[0]
            system.children = [child for child in system.children if child.name != "TimeCreated"]
            return tree

        def record_with_legacy_provenance(path, kind, details):
            if header_only and kind == "eventlog-event":
                self.assertEqual(details["timestamp_source"], "record-header")
                details = {**details, "timestamp_source": "System/TimeCreated"}
            return build_record(path, kind, details)

        def normalize_legacy_event(**kwargs):
            if header_only:
                return normalize(**kwargs)
            # WHY: Before #215 the partial decode displayed the recovered BinXML timestamp,
            # but FILETIME, ordering ticks, and validation still came from the record header.
            recovered = kwargs["data"]["binxml_system_fields"]["TimeCreated"]
            self.assertEqual(eventlog.normalize_timestamp(recovered), legacy_time)
            return normalize(**{**kwargs, "event_created_at": recovered})

        def detection_before(record, rule):
            built = build_detection(record, rule)
            if not header_only:
                for key in review_carryover.ADDED_PROVENANCE_DETAIL_KEYS:
                    built.details.pop(key, None)
            return built

        with (
            tempfile.TemporaryDirectory() as temp,
            unittest.mock.patch.dict(os.environ, {"RAPIDTRIAGE_EVTX_ENGINE": "python"}),
            unittest.mock.patch.object(
                eventlog.EvtxChunkDecoder, "decode_record", side_effect=eventlog.EvtxDecodeError("fixture partial decode"),
            ) if not header_only else nullcontext(),
        ):
            base = Path(temp)
            selected = base / "selected"
            source = selected / "Windows/System32/winevt/Logs/Security.evtx"
            source.parent.mkdir(parents=True)
            event = _event(83, 1)
            event.header_filetime = filetime(_when(2))

            def write_event() -> None:
                writer = EvtxWriter()
                with unittest.mock.patch.object(fixture, "system_tree", no_system_time) if header_only else nullcontext():
                    writer.build_chunk([event])
                source.write_bytes(writer.file_bytes())

            def event_rows(output: Path) -> dict[str, tuple[int, dict[str, object]]]:
                rows = review_carryover._Rows(output, str(output), str(selected))
                return {
                    row["artifact_type"]: (index, row)
                    for index, row in rows.iter_rows(output / "artifacts/rapidtriage-artifacts-eventlog.json", "artifacts")
                    if row["artifact_type"] in {"eventlog-event", "eventlog-detection"}
                }

            write_event()
            original = base / "original"
            with (
                unittest.mock.patch.object(eventlog.native_records, "normalize_event_details", normalize_legacy_event),
                unittest.mock.patch.object(eventlog.native_records, "event_record", record_with_legacy_provenance),
                unittest.mock.patch.object(eventlog.detections, "build_builtin_detection_record", detection_before),
                unittest.mock.patch.object(
                    eventlog.triage_projection, "EVENTLOG_TRIAGE_IDENTITY_KEYS",
                    tuple(
                        key for key in eventlog.EVENTLOG_TRIAGE_IDENTITY_KEYS
                        if header_only or key not in {"timestamp_source", "evtx_legacy_display_timestamp"}
                    ),
                ),
            ):
                self.assertEqual(run_cli(
                    str(selected), "--output-dir", str(original), *RUN_ARGS, "--eventlog-record-detail", detail,
                ), 0)
            old_rows = event_rows(original)
            self.assertEqual(set(old_rows), {"eventlog-event", "eventlog-detection"})
            with api_test_client(RunJobStore(), case_db_roots=[temp]) as client:
                response = client.post("/api/runs/import", json={"output_dir": str(original)})
                self.assertEqual(response.status_code, 201, response.text)
                run_id = response.json().get("run_id") or response.json()["run"]["run_id"]
                counts = client.get(f"/api/runs/{run_id}/review-counts").json()
                for kind, (index, row) in old_rows.items():
                    self.assertEqual(row["details"]["timestamp"], legacy_time)
                    if header_only:
                        self.assertEqual(row["details"]["timestamp_source"], "System/TimeCreated")
                    if detail == "full" and kind == "eventlog-event":
                        manifest = row["details"]["evtx_report_citation_manifest"]
                        self.assertEqual(manifest["row_identity"]["timestamp"], legacy_time)
                        fields = row["details"]["event_semantics_profile"]["source_field_values"]
                        self.assertEqual(fields["event_created_at"], legacy_time)
                    pointer = f"/artifacts/{index}"
                    mark = client.post("/api/case-db/review-batch", json={
                        "database": counts["database"], "case_id": counts["case_id"], "run_id": run_id,
                        "targets": [{"collection": "artifacts", "kind": "eventlog", "locator": pointer}],
                        "status": "relevant", "note": kind, "include_in_report": True,
                    })
                    self.assertEqual(mark.json().get("updated_count"), 1, mark.text)
                    bookmark = client.post(f"/api/runs/{run_id}/bookmarks", json={
                        "source": "artifacts:eventlog", "pointer": pointer, "note": kind, "include_in_report": True,
                    })
                    self.assertEqual(bookmark.status_code, 200, bookmark.text)

            for unchanged in (True, False):
                with self.subTest(unchanged=unchanged):
                    replay = base / ("same" if unchanged else "changed")
                    if not unchanged:
                        event.computer = "OTHER-SYNTHETIC-HOST"
                        write_event()
                    self.assertEqual(run_cli(
                        str(selected), "--replay-audit", str(original / "rapidtriage-run-audit.json"),
                        "--output-dir", str(replay),
                    ), 0)
                    new_rows = event_rows(replay)
                    for kind, (_, new_row) in new_rows.items():
                        self.assertEqual(new_row["details"]["timestamp"], replay_time)
                        self.assertEqual(new_row["details"]["timestamp_source"], "record-header")
                        if header_only:
                            self.assertEqual(new_row["details"]["evtx_binxml_status"], "decoded")
                        if detail == "full" and kind == "eventlog-event":
                            manifest = new_row["details"]["evtx_report_citation_manifest"]
                            self.assertEqual(manifest["row_identity"]["timestamp"], replay_time)
                            fields = new_row["details"]["event_semantics_profile"]["source_field_values"]
                            self.assertEqual(fields["event_created_at"], replay_time)
                        before = old_rows[kind][1]["details"]
                        after = new_row["details"]
                        digest = "evtx_record_sha256" if kind == "eventlog-event" else "source_hashes"
                        self.assertEqual(after[digest] == before[digest], unchanged)
                    receipt = json.loads((replay / "rapidtriage-review-carryover.json").read_bytes())
                    for key in ("case_db_marks", "case_bookmarks"):
                        with self.subTest(kind=key):
                            self.assertEqual({entry["note"] for entry in receipt[key]}, set(old_rows))
                            for entry in receipt[key]:
                                self.assertEqual(entry["carried"], unchanged, entry)
                                self.assertTrue(entry["include_in_report"])
                                if unchanged:
                                    self.assertEqual(
                                        entry["match"],
                                        "same-evtx-record-provenance-corrected" if header_only
                                        else "same-evtx-record-display-time-corrected",
                                    )
                    if unchanged:
                        with closing(sqlite3.connect(replay / CASE_DB_FILE_NAME)) as connection:
                            notes = connection.execute("SELECT note FROM review_mark WHERE include_in_report = 1")
                            self.assertEqual({note for (note,) in notes}, set(old_rows))
                        case = json.loads((replay / "rapidtriage-case.json").read_bytes())
                        included = {item["note"] for item in case["bookmarks"] if item["review"]["include_in_report"]}
                        self.assertEqual(included, set(old_rows))

    def test_replay_carries_report_mark_and_bookmark_for_unchanged_legacy_poster(self) -> None:
        from PIL import Image

        from rapidtriage.artifacts import media

        profile = media.preview_image_profile

        def legacy_profile(path, *, capped=True):
            fields = profile(path, capped=capped)
            fields.pop("reason", None)  # WHY: The older audit schema kept the pixel limit but not its reason.
            return fields

        with tempfile.TemporaryDirectory() as temp, unittest.mock.patch.object(media.pixels, "IMAGE_MAX_PIXELS", 10):
            base = Path(temp)
            selected = base / "selected"
            selected.mkdir()
            (selected / "clip.mp4").write_bytes(b"synthetic video")
            Image.new("RGB", (4, 3)).save(selected / "clip.png")
            original = base / "original"
            with unittest.mock.patch.object(media.av_sidecars, "preview_image_profile", legacy_profile):
                self.assertEqual(run_cli(str(selected), "--output-dir", str(original), *RUN_ARGS,
                                         "--media-hash-profile", "full"), 0)
            rows = review_carryover._Rows(original, str(original), str(selected))
            index, video = next(
                (index, row) for index, row in rows.iter_rows(
                    original / "artifacts/rapidtriage-artifacts-media-image.json", "artifacts"
                ) if row["artifact_type"] == "media-video"
            )
            self.assertEqual(video["details"]["preview_sidecars"][0]["image_profile"]["parse_status"], "pixel-limit")
            pointer = f"/artifacts/{index}"
            with api_test_client(RunJobStore(), case_db_roots=[temp]) as client:
                response = client.post("/api/runs/import", json={"output_dir": str(original)})
                self.assertEqual(response.status_code, 201, response.text)
                run_id = response.json().get("run_id") or response.json()["run"]["run_id"]
                counts = client.get(f"/api/runs/{run_id}/review-counts").json()
                mark = client.post("/api/case-db/review-batch", json={
                    "database": counts["database"], "case_id": counts["case_id"], "run_id": run_id,
                    "targets": [{"collection": "artifacts", "kind": "media-image", "locator": pointer}],
                    "status": "relevant", "note": "Reviewed clip", "include_in_report": True,
                })
                self.assertEqual(mark.json().get("updated_count"), 1, mark.text)
                bookmark = client.post(f"/api/runs/{run_id}/bookmarks", json={
                    "source": "artifacts:media-image", "pointer": pointer,
                    "note": "Bookmarked clip", "include_in_report": True,
                })
                self.assertEqual(bookmark.status_code, 200, bookmark.text)

            for unchanged in (True, False):
                with self.subTest(unchanged=unchanged):
                    replay = base / ("same" if unchanged else "changed")
                    if not unchanged:
                        Image.new("RGB", (4, 3), "red").save(selected / "clip.png")
                    self.assertEqual(run_cli(
                        str(selected), "--replay-audit", str(original / "rapidtriage-run-audit.json"),
                        "--output-dir", str(replay),
                    ), 0)
                    receipt = json.loads((replay / "rapidtriage-review-carryover.json").read_bytes())
                    for key in ("case_db_marks", "case_bookmarks"):
                        with self.subTest(kind=key):
                            entry, = receipt[key]
                            self.assertEqual(entry["carried"], unchanged, entry)
                            self.assertTrue(entry["include_in_report"])
                    if unchanged:
                        with closing(sqlite3.connect(replay / CASE_DB_FILE_NAME)) as connection:
                            self.assertEqual(connection.execute(
                                "SELECT note FROM review_mark WHERE include_in_report = 1"
                            ).fetchall(), [("Reviewed clip",)])
                        case = json.loads((replay / "rapidtriage-case.json").read_bytes())
                        bookmark, = case["bookmarks"]
                        self.assertEqual(bookmark["note"], "Bookmarked clip")
                        self.assertTrue(bookmark["review"]["include_in_report"])

    def test_stale_bookmark_is_not_carried(self) -> None:
        # The output was rewritten after the bookmark was saved: the row at its pointer is no
        # longer the reviewed one (its saved digest differs), so the replay must not certify it.
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            write_selection(base / "selected")
            original = base / "run"
            self.assertEqual(run_cli(str(base / "selected"), "--output-dir", str(original), *RUN_ARGS), 0)
            client = api_test_client(RunJobStore(), case_db_roots=[temp])
            with client:
                response = client.post("/api/runs/import", json={"output_dir": str(original)})
                run_id = response.json().get("run_id") or response.json()["run"]["run_id"]
                for pointer in ("/events/0", "/events/1"):
                    response = client.post(f"/api/runs/{run_id}/bookmarks", json={"source": "timeline", "pointer": pointer, "note": pointer})
                    self.assertEqual(response.status_code, 200, response.text)
            case_path = original / "rapidtriage-case.json"
            case_payload = json.loads(case_path.read_text(encoding="utf-8"))
            case_payload["bookmarks"][0]["reference"]["row_sha256"] = "0" * 64
            case_path.write_text(json.dumps(case_payload), encoding="utf-8")
            replay = base / "replay"
            self.assertEqual(
                run_cli(str(base / "selected"), "--replay-audit", str(original / "rapidtriage-run-audit.json"), "--output-dir", str(replay)), 0
            )
            carryover = json.loads((replay / "rapidtriage-review-carryover.json").read_text(encoding="utf-8"))
            self.assertEqual(carryover["summary"]["case_bookmarks"], {"found": 2, "carried": 1, "not_carried": 1})
            self.assertEqual([entry.get("reason") for entry in carryover["case_bookmarks"]], ["original-row-stale", None])
            replayed = json.loads((replay / "rapidtriage-case.json").read_text(encoding="utf-8"))
            self.assertEqual([item["note"] for item in replayed["bookmarks"]], ["/events/1"])

    def test_replay_stops_when_recorded_image_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            image = base / "D26.img"
            image.write_bytes(b"D26 synthetic container")
            write_selection(base / "selected")
            original = base / "run"
            self.assertEqual(
                run_cli(str(base / "selected"), "--output-dir", str(original), "--source-image", str(image), *RUN_ARGS), 0
            )
            image.unlink()
            stderr = io.StringIO()
            with redirect_stderr(stderr), redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                main(["run", str(base / "selected"), "--replay-audit", str(original / "rapidtriage-run-audit.json"),
                      "--output-dir", str(base / "replay")])
            self.assertIn("--source-image", stderr.getvalue())
            self.assertIn("원본 이미지", stderr.getvalue())


class ReportItemCapDefaultTests(unittest.TestCase):
    def test_cli_and_core_report_exports_default_to_the_report_item_cap(self) -> None:
        import inspect

        from rapidtriage.cli.parser import build_parser
        from rapidtriage.core.bundle import build_submission_bundle

        parser = build_parser()
        self.assertEqual(parser.parse_args(["case-db-report", "case.db", "--case-id", "c"]).max_items, 5000)
        bundle = parser.parse_args(["bundle", "case.json", "--allowed-root", "root", "--output-dir", "out"])
        self.assertEqual(bundle.max_items, 5000)
        for function in (build_submission_manifest, build_submission_bundle, CaseDatabase.export_reviewed_items):
            with self.subTest(function=function.__qualname__):
                self.assertEqual(inspect.signature(function).parameters["max_items"].default, 5000)


if __name__ == "__main__":
    unittest.main()
