"""접수 dashboard 브리핑 (GET /api/runs/{run_id}/briefing): counts over outputs the run already made."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

try:
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app, triage_flags

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "briefing-test-token"
CLEARED = "eventlog.log_cleared"
SERVICE = "eventlog.new_service"


def _flag(rule_id: str, grade: str) -> dict[str, object]:
    return {"id": rule_id, "grade": grade, "label": rule_id, "evidence": {}}


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for briefing API tests")
class RunBriefingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rule_rows: dict[str, dict[str, int]] = {}
        triage_flags.clear_flags_index_cache()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.run_dir = self.base / "run"
        self.run_dir.mkdir()
        self.store = RunJobStore()
        self.client: TestClient | None = None

    def write_run_summary(self, *, parser_errors: list[str] | None = None, warnings: list[dict[str, object]] | None = None) -> str:
        outputs: dict[str, str] = {}
        if parser_errors is not None:
            path = self.run_dir / "artifacts_eventlog.json"
            path.write_text(json.dumps({"artifacts": [], "parser_errors": parser_errors}), encoding="utf-8")
            outputs["artifacts_eventlog"] = str(path)
        summary_path = self.run_dir / "rapidtriage-run-summary.json"
        outputs["summary"] = str(summary_path)
        payload: dict[str, object] = {
            "profile_version": "rapidtriage-run-summary-v1",
            "mode": "hacking",
            "root": str(self.base / "evidence"),
            "output_dir": str(self.run_dir),
            "outputs": outputs,
        }
        if warnings is not None:
            payload["processing"] = {"warnings": warnings}
        summary_path.write_text(json.dumps(payload), encoding="utf-8")
        run_id = self.store.import_completed_run(self.run_dir).run_id
        self.client = TestClient(create_app(self.store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        return run_id

    def write_flag_set(self, lines: list[dict[str, object]]) -> None:
        directory = self.run_dir / "analyses" / "flags-1"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "flags.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
        by_rule: dict[str, int] = {}
        by_grade = {"A": 0, "B": 0, "C": 0}
        for line in lines:
            for item in line["flags"]:
                by_rule[item["id"]] = by_rule.get(item["id"], 0) + 1
                by_grade[item["grade"]] = by_grade.get(item["grade"], 0) + 1
        (directory / "summary.json").write_text(
            json.dumps(
                {
                    "status": "completed",
                    "generated_at": "2024-06-01T00:00:00+00:00",
                    "catalog_version": "test",
                    "rule_versions": {rule_id: 1 for rule_id in by_rule},
                    "flagged_rows": len(lines),
                    "rows_by_best_grade": by_grade,
                    "by_rule": by_rule,
                    **({"by_rule_list": self.rule_rows} if self.rule_rows else {}),
                    "by_kind": {},
                    "by_kind_type": {},
                    "policy_sources": [],
                }
            ),
            encoding="utf-8",
        )
        (directory / "rows.jsonl").write_text("", encoding="utf-8")
        (directory / "analysis.json").write_text(
            json.dumps(
                {
                    "analysis_id": "flags-1",
                    "kind": "triage-flags",
                    "status": "completed",
                    "created_at": "2024-06-01T00:00:00+00:00",
                    "finished_at": "2024-06-01T00:00:00+00:00",
                    "row_count": 0,
                    "options": {},
                }
            ),
            encoding="utf-8",
        )

    def test_lines_count_flagged_rules_by_severity_highest_first(self) -> None:
        run_id = self.write_run_summary()
        self.write_flag_set(
            [
                {"kind": "eventlog", "record_index": 0, "flags": [_flag(CLEARED, "A")]},
                {"kind": "eventlog", "record_index": 1, "flags": [_flag(CLEARED, "A")]},
                {"kind": "eventlog", "record_index": 2, "flags": [_flag(CLEARED, "A")]},
                {"kind": "eventlog", "record_index": 3, "flags": [_flag(CLEARED, "A")]},
                {"kind": "eventlog", "record_index": 4, "flags": [_flag(SERVICE, "B")]},
                {"kind": "eventlog", "record_index": 5, "flags": [_flag(SERVICE, "B")]},
            ]
        )
        payload = self.client.get(f"/api/runs/{run_id}/briefing").json()
        self.assertTrue(payload["completed"])
        lines = payload["lines"]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["severity"], "경고")
        self.assertIn("4건", lines[0]["text"])
        self.assertEqual(lines[0]["route"], {"collection": "artifacts", "flags": [CLEARED]})
        self.assertEqual(lines[1]["severity"], "주의")
        self.assertIn("2건", lines[1]["text"])
        self.assertEqual(lines[1]["route"], {"collection": "artifacts", "flags": [SERVICE]})

    def test_a_line_opens_the_list_that_holds_its_rows(self) -> None:
        run_id = self.write_run_summary()
        self.rule_rows = {CLEARED: {"files:inventory": 1}, SERVICE: {"artifacts": 2, "analysis": 3}}
        self.write_flag_set([{"kind": "files:inventory", "record_index": 0, "flags": [_flag(CLEARED, "A")]}, {"kind": "eventlog", "record_index": 1, "flags": [_flag(SERVICE, "B")]}])
        lines = self.client.get(f"/api/runs/{run_id}/briefing").json()["lines"]
        self.assertEqual([line["route"] for line in lines], [{"collection": "files", "category": "inventory", "flags": [CLEARED]}, {"collection": "artifacts", "flags": [SERVICE]}, None])
        for line, ending in zip(lines, (" 1건", " 2건(아티팩트)", " 3건(추가 분석 결과)"), strict=True):
            self.assertTrue(line["text"].endswith(ending), line["text"])

    def test_no_findings_and_no_problems_is_one_ok_line(self) -> None:
        run_id = self.write_run_summary()
        self.write_flag_set([])
        payload = self.client.get(f"/api/runs/{run_id}/briefing").json()
        self.assertEqual(payload["lines"], [{"severity": "정상", "text": "분석 완료: 오류 없음", "route": None}])

    def test_missing_flag_set_and_unjudged_rules_are_not_a_clean_result(self) -> None:
        """A run without flag set has not been checked; a rule without input has judged nothing."""
        run_id = self.write_run_summary()
        lines = self.client.get(f"/api/runs/{run_id}/briefing").json()["lines"]
        self.assertEqual(lines, [{"severity": "주의", "text": "특이사항을 계산한 결과가 없음", "route": None}])
        self.write_flag_set([])
        summary = self.run_dir / "analyses" / "flags-1" / "summary.json"
        entry = {"id": CLEARED, "reason": "no-output", "reason_ko": "수집하지 않음"}
        summary.write_text(json.dumps({**json.loads(summary.read_text(encoding="utf-8")), "not_evaluated": [entry]}), encoding="utf-8")
        triage_flags.clear_flags_index_cache()
        lines = self.client.get(f"/api/runs/{run_id}/briefing").json()["lines"]
        self.assertEqual([line["text"] for line in lines], ["판정하지 않은 특이사항 지표 1종(입력 없음)", "분석 완료: 오류 없음"])
        section = self.client.get(f"/api/runs/{run_id}/tree").json()["flags"]
        self.assertEqual(section["not_evaluated"], [{**entry, "label": section["not_evaluated"][0]["label"], "grade": "A"}])

    def test_parser_errors_and_step_warnings_become_process_lines(self) -> None:
        run_id = self.write_run_summary(
            parser_errors=["broken row 1", "broken row 2"],
            warnings=[{"step": "collect", "level": "warning", "message": "느림"}],
        )
        payload = self.client.get(f"/api/runs/{run_id}/briefing").json()
        lines = payload["lines"]
        self.assertEqual(lines[0], {"severity": "경고", "text": "처리 오류 2건", "route": {"collection": "process"}})
        self.assertEqual(lines[1], {"severity": "주의", "text": "처리 경고 1건", "route": {"collection": "process"}})

    def test_cap_at_twenty_lines(self) -> None:
        run_id = self.write_run_summary()
        rule_ids = [f"eventlog.fake_rule_{i}" for i in range(25)]
        # WHY: a briefing line is one evidence row count; synthesize by_rule directly to test the cap.
        directory = self.run_dir / "analyses" / "flags-1"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "flags.jsonl").write_text("", encoding="utf-8")
        (directory / "summary.json").write_text(
            json.dumps(
                {
                    "status": "completed",
                    "generated_at": "2024-06-01T00:00:00+00:00",
                    "catalog_version": "test",
                    "rule_versions": {},
                    "flagged_rows": 0,
                    "rows_by_best_grade": {"A": 0, "B": 0, "C": 0},
                    "by_rule": {rule_id: 1 for rule_id in rule_ids},
                    "by_kind": {},
                    "by_kind_type": {},
                    "policy_sources": [],
                }
            ),
            encoding="utf-8",
        )
        (directory / "rows.jsonl").write_text("", encoding="utf-8")
        (directory / "analysis.json").write_text(
            json.dumps(
                {
                    "analysis_id": "flags-1",
                    "kind": "triage-flags",
                    "status": "completed",
                    "created_at": "2024-06-01T00:00:00+00:00",
                    "finished_at": "2024-06-01T00:00:00+00:00",
                    "row_count": 0,
                    "options": {},
                }
            ),
            encoding="utf-8",
        )
        payload = self.client.get(f"/api/runs/{run_id}/briefing").json()
        self.assertEqual(len(payload["lines"]), 20)
        self.assertEqual(payload["lines"][-1], {"severity": "정보", "text": "그 밖의 항목 6종은 여기에 표시하지 않음", "route": None})

    def test_requires_auth_token(self) -> None:
        client = TestClient(create_app(RunJobStore(), auth_token=TOKEN))
        self.assertEqual(client.get("/api/runs/x/briefing").status_code, 401)


if __name__ == "__main__":
    unittest.main()
