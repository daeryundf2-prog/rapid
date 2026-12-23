"""Sentences of the report templates state only what a record holds."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

from rapidtriage import __version__
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.run_locator import canonical_run_case
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.report_markdown import inline_segments
from rapidtriage.core.reporting import append_processing_sections
from rapidtriage.core.run.markdown import build_disclosure_section
from rapidtriage.core.source_handling import acquisition_records
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

IMAGE = {
    "type": "e01",
    "source_path": "D:/ev/pc.E01",
    "analysis_root": "D:/out/stage",
    "source_integrity": {"path": "D:\\ev\\pc.E01", "size": 9, "hash_status": "computed", "sha256": "ab" * 32},
}


def expert(run_summary: dict[str, object], **case: object) -> str:
    return build_case_report_markdown(
        run_summary={"steps": [], **run_summary},
        case_payload={"bookmarks": [], "summary": {}, **case},
        submission_manifest={"items": case.get("items") or [], "summary": {}, "generated_at": "2024-05-03T00:00:00+00:00"},
        metadata={"template": "korean-expert"},
    )


class ExpertReportSourceHandlingTests(unittest.TestCase):
    def test_nothing_is_claimed_about_a_source_no_record_describes(self) -> None:
        """ISO/IEC 27037 5.4: how the original was handled is documented, not assumed."""
        text = expert({})
        self.assertNotIn("읽기 전용으로 처리하였으며", text)
        self.assertNotIn("외부 전송 없음", text)
        for line in (
            "- 분석 대상: 원본을 직접 읽었는지 추출 사본을 분석했는지 기록이 없어 알 수 없음.",
            "- 쓰기 방지: 기록 없음. 원본을 읽기 전용으로 다루었는지는 이 보고서로 확인할 수 없음.",
            "- 원본 이미지 SHA-256: 알 수 없음(기록 없음)",
            "- 분석에 쓴 Rapid 버전: 알 수 없음(기록 없음)",
        ):
            self.assertIn(line, text)

    def test_the_read_only_setting_of_the_run_is_not_a_write_blocker(self) -> None:
        """``safety.read_only`` keeps the run from saving extracted copies (rapidtriage run --help)."""
        text = expert({"safety": {"read_only": True}, "source": IMAGE, "tool_version": "0.1.9"})
        self.assertIn("- 쓰기 방지: 기록 없음.", text)
        self.assertIn("- 읽기 전용 실행 옵션: 켜짐으로 기록됨", text)
        self.assertIn("- 분석 입력 종류: E01 이미지", text)
        self.assertIn(f"- 원본 이미지 SHA-256 (`D:\\ev\\pc.E01`): `{'ab' * 32}`", text)
        self.assertIn(f"- 이 보고서를 만든 Rapid 버전: `{__version__}`", text)
        self.assertIn("- 분석에 쓴 Rapid 버전: `0.1.9`", text)

    def test_a_hash_the_run_put_off_is_stated_as_not_computed(self) -> None:
        parts = [{"path": "/ev/a.001", "hash_status": "deferred-large-source", "sha256": None}]
        self.assertIn(
            "- 원본 이미지 SHA-256 (`/ev/a.001`): 계산하지 않음(파일이 커서 처리 작업이 미룸)",
            expert({"source": {**IMAGE, "type": "raw-image", "source_integrity": parts}}),
        )

    def test_recorded_write_blocker_and_hash_check_are_cited(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "case.db"
            database = CaseDatabase(path)
            database.initialize()
            database.create_case(case_id="c1", name="t")
            database.record_acquisition_metadata(
                case_id="c1", operator="kim", write_blocker="Tableau T35u S/N 1234", whole_source_sha256="CD" * 32,
                acquisition_completed_at="2024-05-01T03:00:00+00:00",
            )
            acquisitions = acquisition_records(path, "c1")
            self.assertEqual(acquisition_records(Path(temp) / "none.db", "c1"), [])
        verification = {"hash_status_label": "해시 일치", "hash_message": "EWF 내장 MD5", "hash_checked_at": "2024-05-02T00:00:00+00:00"}
        text = expert({"source": IMAGE}, source_handling={"acquisitions": acquisitions, "verification": verification})
        self.assertIn("Tableau T35u S/N 1234 (기록자 kim, 수집 완료 2024-05-01T03:00:00+00:00)", text)
        self.assertNotIn("- 쓰기 방지: 기록 없음", text)
        self.assertIn(f"`{'cd' * 32}`", text)
        self.assertIn("- 케이스에 등록한 증거의 해시 검증: 해시 일치 (EWF 내장 MD5, 확인 시각 2024-05-02T00:00:00+00:00)", text)

    def test_references_point_to_the_chapter_that_holds_the_results(self) -> None:
        text = expert({})
        self.assertIn("감정 결과는 제4장 및 부록과 같음.", text)
        self.assertIn("## 4. 감정 결과", text)
        self.assertNotIn("제5장에서", text)

    def test_a_pipe_or_line_break_in_a_name_stays_in_its_table_cell(self) -> None:
        """GFM 4.10: a literal ``|`` inside a cell is written ``\\|``."""
        bookmark = {"summary": "a|b\nc", "reference": {"command": "files"}, "review": {"include_in_report": True}, "note": "x | y"}
        text = expert({}, bookmarks=[bookmark], items=[{"path": "n|m.txt", "sha256": "0" * 64}])
        rows = [line for line in text.splitlines() if line.startswith("|") and ("n\\|m" in line or "a\\|b" in line)]
        self.assertEqual([row.replace("\\|", "").count("|") for row in rows], [4, 6])
        cells = "".join(part for _kind, part in inline_segments(rows[1]))
        self.assertIn("a|b ¶ c", cells)
        self.assertIn("x | y", cells)


class OtherTemplateTests(unittest.TestCase):
    def test_technical_appendix_names_the_recorded_source_kind(self) -> None:
        """Run summaries hold ``source.type`` (core/run/source.py); there is no ``source.kind``."""
        text = build_case_report_markdown(
            run_summary={"steps": [], "source": IMAGE},
            case_payload={"bookmarks": [], "summary": {}},
            submission_manifest={"items": [], "summary": {}},
            metadata={"template": "technical-appendix"},
        )
        self.assertIn("- 입력 종류: E01 이미지", text)

    def test_missing_records_are_not_reported_as_a_clean_result(self) -> None:
        section = build_disclosure_section({})
        self.assertIn("- 누락 도구: 알 수 없음(기록 없음)", section)
        self.assertIn("- 상한/절단 적용 단계: 알 수 없음(기록 없음)", section)
        lines: list[str] = []
        append_processing_sections(lines, {"warnings": [], "decisions": []}, {"status": "unknown", "check_count": 0})
        self.assertIn("- 점검 기록이 없음", lines)


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class ExpertReportRouteTests(unittest.TestCase):
    def test_report_cites_the_records_of_the_run_and_of_its_evidence_item(self) -> None:
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {"RAPIDTRIAGE_ANALYSIS_ROOTS": temp}):
            base = Path(temp).resolve()
            evidence, run_dir = base / "evidence", base / "run"
            evidence.mkdir()
            run_dir.mkdir()
            summary_path = run_dir / "rapidtriage-run-summary.json"
            summary = {
                "profile_version": "rapidtriage-run-summary-v1", "mode": "hacking", "root": str(evidence), "output_dir": str(run_dir),
                "outputs": {"summary": str(summary_path)}, "steps": [], "safety": {"read_only": False},
                "source": {"type": "folder", "source_path": str(evidence), "analysis_root": str(evidence)},
            }
            summary_path.write_text(json.dumps(summary), encoding="utf-8")
            store = RunJobStore()
            run_id = store.import_completed_run(run_dir).run_id
            database, case_id = canonical_run_case(summary, run_id)
            records = CaseDatabase(database)
            records.initialize()
            records.create_case(case_id=case_id, name="t")
            records.record_acquisition_metadata(case_id=case_id, write_blocker="T35u")
            client = TestClient(create_app(store, auth_token="t", cases_db_path=base / "cases.db"), headers={"X-RapidTriage-Token": "t"})
            case = client.post("/api/cases", json={"case_number": "C-1", "name": "n", "case_type": "기타"}).json()["case"]
            linked = client.post(f"/api/cases/{case['case_id']}/runs/link", json={"run_id": run_id, "evidence_number": "E-01"})
            self.assertEqual(linked.status_code, 201, linked.text)
            created = client.post(f"/api/runs/{run_id}/case-report", json={"template": "korean-expert"})
            self.assertEqual(created.status_code, 200, created.text)
            text = created.json()["markdown"]
        self.assertIn("): T35u", text)
        self.assertIn("- 케이스에 등록한 증거의 해시 검증: 해시 검증 안 함", text)
        self.assertIn("- 읽기 전용 실행 옵션: 꺼짐으로 기록됨.", text)


if __name__ == "__main__":
    unittest.main()
