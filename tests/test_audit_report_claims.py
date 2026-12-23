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

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.run_locator import canonical_run_case
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.report_sections import check_result
from rapidtriage.core.source_handling import acquisition_records
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

IMAGE = {
    "type": "e01",
    "source_path": "D:/ev/pc.E01",
    "analysis_root": "D:/out/stage",
    "source_integrity": {"path": "D:\\ev\\pc.E01", "size": 9, "hash_status": "computed", "sha256": "ab" * 32},
}


def report(run_summary: dict[str, object], template: str = "korean-expert", **options: object) -> str:
    return build_case_report_markdown(
        run_summary={"steps": [], **run_summary},
        case_payload={"bookmarks": [], "summary": {}},
        submission_manifest={"items": [], "summary": {}, "generated_at": "2024-05-03T00:00:00+00:00"},
        metadata={"template": template},
        **options,
    )


class ExpertReportSourceHandlingTests(unittest.TestCase):
    def test_nothing_is_claimed_about_a_source_no_record_describes(self) -> None:
        """ISO/IEC 27037 5.4: how the original was handled is documented, not assumed."""
        text = report({})
        for line in (
            "원본을 직접 읽었는지 사본을 분석했는지 기록이 없습니다.",
            "쓰기방지 장치 사용, 인계·인수 일시와 담당자, 봉인 상태는 처리 기록에 없으므로",
            "| 분석 프로그램 | 알 수 없음(기록 없음) |",
        ):
            self.assertIn(line, text)
        self.assertNotIn("| 쓰기방지 장치 |", text)

    def test_the_read_only_setting_of_the_run_is_not_a_write_blocker(self) -> None:
        """``safety.read_only`` keeps the run from saving extracted copies (rapidtriage run --help)."""
        text = report({"safety": {"read_only": True}, "source": IMAGE, "tool_version": "0.1.9"}, "technical-appendix")
        self.assertRegex(text, r"\| 읽기 전용 실행 \| 예.*쓰기방지 장치가 아닙니다")
        self.assertIn("| 분석 프로그램 | Rapid 0.1.9 |", text)
        self.assertNotIn("프로그램 버전의 기록이 없어", text)
        self.assertIn(f"`{'ab' * 32}`", text)

    def test_a_hash_the_run_put_off_is_stated_as_not_computed(self) -> None:
        parts = [{"path": "/ev/a.001", "hash_status": "deferred-large-source", "sha256": None}]
        self.assertIn(
            "| SHA-256 | 파일이 커서 처리할 때 계산하지 않았습니다. |",
            report({"source": {**IMAGE, "type": "raw-image", "source_integrity": parts}}),
        )

    def test_a_recorded_write_blocker_and_acquisition_hash_are_cited(self) -> None:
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
        text = report({"source": IMAGE}, acquisitions=acquisitions)
        self.assertRegex(text, r"\| 쓰기방지 장치 \| Tableau T35u S/N 1234.*기록자 kim.*수집 완료 2024")
        self.assertIn("수집 기록에 적힌 쓰기방지 장치는 제2장에 있습니다.", text)
        self.assertNotIn("쓰기방지 장치 사용, 인계", text)
        self.assertIn(f"`{'cd' * 32}`", text)

    def test_a_check_without_a_record_is_not_a_clean_result(self) -> None:
        self.assertEqual(check_result({"silent_failure_detection": {"check_count": 0, "risk_check_count": 0}}), "점검 기록 없음")
        self.assertEqual(check_result({"silent_failure_detection": {"check_count": 4, "risk_check_count": 0}}), "이상 없음")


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
        self.assertIn("| 쓰기방지 장치 | T35u |", text)
        self.assertIn("읽기 전용 실행 옵션은 켜지 않고", text)


if __name__ == "__main__":
    unittest.main()
