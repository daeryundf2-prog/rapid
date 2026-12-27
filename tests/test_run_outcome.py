"""A run whose stage failed is partial wherever its result is shown: record, console, report, command line, reopened, imported."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.artifacts import get_artifact_collector
from rapidtriage.cli import main
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.report_disclosures import collect_disclosures
from rapidtriage.core.report_text import message_text
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.later_run import EARLIER_RESULT_NOTICE, RERUN_STOPPED
from rapidtriage.core.run.plan import find_task, plan_outcome, settled_run_plan
from rapidtriage.core.run.progress import RUN_PROGRESS_FILE_NAME
from rapidtriage.core.triage_rules import stage as triage_stage
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

SUMMARY_NAME = "rapidtriage-run-summary.json"
SKIPPED = ["messaging", "mobile", "media-docs", "cross-platform", "memory", "manifest"]
BROWSER_LOST = "‘브라우저(캐시·WebCache 포함)’ 단계가 실패해 이 단계의 흔적이 결과에 없습니다."


def api_client(store: RunJobStore) -> TestClient:
    return TestClient(create_app(store, auth_token="synthetic-token"), headers={"X-RapidTriage-Token": "synthetic-token"})


def failing_browser() -> mock._patch:
    return mock.patch.object(type(get_artifact_collector("browser")), "collect", side_effect=ValueError("synthetic failure"))


def failing_case_db() -> mock._patch:
    error = sqlite3.OperationalError("database or disk is full")
    return mock.patch.object(CaseDatabase, "import_run_output", side_effect=error)


class RunOutcomeTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()
        (self.evidence / "note.txt").write_text("synthetic\n", encoding="utf-8")
        self.output = self.base / "out"
        self.state = self.base / "state" / "runs.json"

    def run_stages(self, *patches: mock._patch, **options: object) -> dict[str, object]:
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            return run_triage_mode(self.evidence, mode="fraud", output_dir=self.output, skip_groups=SKIPPED[:-1], **options)

    def store(self) -> RunJobStore:
        store = RunJobStore(state_path=self.state)
        self.addCleanup(store._executor.shutdown)
        return store

    def client(self, store: RunJobStore) -> TestClient:
        client = api_client(store)
        self.addCleanup(client.close)
        return client

    def test_a_failed_collector_makes_the_run_partial_for_every_reader(self) -> None:
        summary = self.run_stages(failing_browser())
        self.assertEqual(summary["plan"]["outcome"], "partial")
        report = (self.output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        self.assertIn(f"| 처리 결과 | 일부 완료. {BROWSER_LOST} |", report)
        self.assertRegex(report, r"\| 브라우저[^|]* \| [^|]*(?:실패|읽지 못함)[^|]* \|")

        imported = self.store().import_completed_run(self.output)
        reopened = self.store().get(imported.run_id)
        for job in (imported, reopened):
            shown = job.to_dict()
            self.assertEqual((shown["status"], shown["plan_outcome"], shown["failure"]["cause"]), ("completed", "partial", BROWSER_LOST))
        listed, = self.client(self.store()).get("/api/runs").json()["runs"]
        self.assertEqual((listed["plan_outcome"], listed["failure"]["cause"]), ("partial", BROWSER_LOST))

    def test_a_case_database_that_could_not_be_built_is_named_with_its_consequence(self) -> None:
        summary = self.run_stages(failing_case_db())
        self.assertEqual(summary["plan"]["outcome"], "partial")
        store = self.store()
        run_id = store.import_completed_run(self.output).run_id
        self.assertEqual(store.get(run_id).stated_failure["cause"], "‘케이스 DB’ 단계가 실패해 검색이 색인 없이 제한된 범위만 찾습니다.")
        client = self.client(store)
        groups = {group["reason_id"]: group for group in client.get(f"/api/runs/{run_id}/problems").json()["groups"]}
        self.assertEqual(groups["step-failed"]["items"][0]["message"], "저장할 드라이브의 공간이 부족합니다 (OperationalError)")
        task = find_task(client.get(f"/api/runs/{run_id}/plan").json(), "persist")
        self.assertEqual((task["status"], task["message"]), ("failed", "저장할 드라이브의 공간이 부족합니다 (OperationalError)"))
        self.assertRegex(build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={}), r"케이스 DB: 케이스 DB를 만들지 못했습니다\(.*공간이 부족합니다")

    def test_a_failed_analysis_stage_is_a_failed_task_also_in_records_that_called_it_completed(self) -> None:
        summary = self.run_stages(mock.patch.object(triage_stage, "TriageInputs", side_effect=RuntimeError("synthetic")))
        self.assertEqual((find_task(summary["plan"], "triage-flags")["status"], summary["plan"]["outcome"]), ("failed", "partial"))

        earlier = copy.deepcopy(summary)
        find_task(earlier["plan"], "triage-flags")["status"] = "completed"
        earlier["plan"]["outcome"] = "complete"
        settled = settled_run_plan(earlier)
        self.assertEqual((find_task(settled, "triage-flags")["status"], settled["outcome"]), ("failed", "partial"))
        self.assertEqual(earlier["plan"]["outcome"], "complete")

    def test_a_record_without_a_plan_is_partial_when_a_step_failed_outright(self) -> None:
        steps = [{"name": "artifacts-browser", "status": "failed_isolated", "artifact_count": 0},
                 {"name": "artifacts-email", "status": "failed_isolated", "artifact_count": 3},
                 {"name": "silent-failure-detector", "status": "failed"}]
        settled = settled_run_plan({"steps": steps})
        self.assertEqual([task["id"] for task in settled["groups"][0]["tasks"]], ["browser"])
        self.assertIsNone(settled_run_plan({"steps": [{"name": "docs", "status": "completed"}]}))

    def test_a_missing_optional_tool_and_an_excluded_group_leave_the_run_complete(self) -> None:
        (self.evidence / "memory.raw").write_bytes(b"\0" * 4096)
        with mock.patch("shutil.which", return_value=None):
            summary = run_triage_mode(self.evidence, mode="hacking", output_dir=self.output, skip_groups=SKIPPED[:4])
        self.assertEqual(find_task(summary["plan"], "memory-volatility")["status"], "completed")
        self.assertEqual(summary["plan"]["outcome"], "complete")

    def test_a_stage_left_running_is_unfinished(self) -> None:
        for status in ("running", "failed"):
            self.assertEqual(plan_outcome({"groups": [{"tasks": [{"id": "docs", "status": status}]}]}), "partial")

    def test_the_command_line_names_the_stage_and_keeps_its_exit_code(self) -> None:
        printed = io.StringIO()
        skipped = [option for group in SKIPPED[:-1] for option in ("--skip-group", group)]
        with failing_browser(), contextlib.redirect_stdout(printed):
            code = main(["run", str(self.evidence), "--mode", "fraud", "--output-dir", str(self.output), *skipped])
        self.assertEqual(code, 0)
        self.assertIn("처리 결과: 일부 완료", printed.getvalue())
        self.assertIn(BROWSER_LOST, printed.getvalue())

    def test_an_import_of_a_folder_whose_later_run_stopped_is_partial(self) -> None:
        self.run_stages()
        store = self.store()
        finished = store.import_completed_run(self.output)
        self.assertEqual(finished.plan_outcome, "complete")
        path = self.output / RUN_PROGRESS_FILE_NAME
        progress = json.loads(path.read_text(encoding="utf-8"))
        progress["status"] = "running"
        progress["plan"].update(outcome=None, started_at="2030-01-01T00:00:00+00:00")
        find_task(progress["plan"], "timeline")["status"] = "running"
        path.write_text(json.dumps(progress), encoding="utf-8")

        again = store.import_completed_run(self.output)
        self.assertEqual((again.run_id, again.plan_outcome), (finished.run_id, RERUN_STOPPED))
        self.assertIn(EARLIER_RESULT_NOTICE, again.stated_failure["cause"])
        self.assertIn("타임라인", " ".join(finding.text for finding in collect_disclosures(again.summary).affecting))
        self.assertEqual(self.store().get(again.run_id).plan_outcome, RERUN_STOPPED)

    def test_a_resumed_run_after_a_failure_is_complete_and_rebuilds_what_depended_on_it(self) -> None:
        self.run_stages(failing_browser())
        resumed = self.run_stages(resume=True)
        self.assertEqual((resumed["plan"]["outcome"], resumed["plan"]["resumed_from"]["outcome"]), ("complete", "partial"))
        self.assertNotIn("timeline", resumed["safety"]["reused_outputs"])

    def test_the_case_report_states_the_outcome(self) -> None:
        summary = self.run_stages(failing_browser())
        self.assertIn("브라우저", limits_of(build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={})))


def limits_of(report: str) -> str:
    # WHY: provenance: the chapter of limits names the loss; the appendix lists only what that chapter does not.
    return report.partition("## 3. 한계")[2].partition("## ")[0]


class RecordedMessageTests(unittest.TestCase):
    def test_known_sentences_are_korean_and_unknown_ones_stay(self) -> None:
        for recorded, shown in (
            ("OperationalError: database is locked", "다른 프로그램이 데이터베이스를 쓰고 있습니다 (OperationalError)"),
            ("[Errno 13] Permission denied: 'C:\\x'", "파일이나 폴더에 접근할 권한이 없습니다: 'C:\\x'"),
            ("truncated Prefetch v30: 10 of 84 bytes required for header and file information",
             "Prefetch v30 파일이 잘렸습니다: 머리글과 파일 정보에 84바이트가 필요한데 10바이트만 있습니다"),
            ("ValueError: synthetic", "ValueError: synthetic"),
            ("snappy: bad length preamble", "snappy: bad length preamble"),
        ):
            with self.subTest(recorded=recorded):
                self.assertEqual(message_text(recorded), shown)

    def test_the_console_reads_korean_and_the_recorded_file_keeps_its_text(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder).resolve() / "run"
            (out / "artifacts").mkdir(parents=True)
            output = out / "artifacts" / "browser.json"
            error = {"kind": "browser", "message": "database is locked", "path": "History", "reason": "locked", "next_action": "다시 실행하세요."}
            output.write_text(json.dumps({"parser_errors": [error]}), encoding="utf-8")
            english = "No browser artifact rows were collected."
            row = {"step": "artifacts-browser", "level": "notice", "message": english}
            recorded = {
                "root": folder, "mode": "fraud", "output_dir": str(out), "outputs": {"artifacts_browser": str(output)},
                "warnings": [row, {**row, "message": "Unlisted sentence."}], "processing": {"warnings": [row]},
                "steps": [{"name": "artifacts-browser", "status": "completed", "warning_messages": [english]}],
            }
            (out / SUMMARY_NAME).write_text(json.dumps(recorded), encoding="utf-8")
            store = RunJobStore()
            self.addCleanup(store._executor.shutdown)
            run_id = store.import_completed_run(out).run_id
            with api_client(store) as client:
                summary = client.get(f"/api/runs/{run_id}/summary").json()
                self.assertEqual([item["message"] for item in summary["warnings"]], ["수집된 행 없음", "Unlisted sentence."])
                self.assertEqual(summary["processing"]["warnings"][0]["message"], "수집된 행 없음")
                self.assertEqual(summary["steps"][0]["warning_messages"], ["수집된 행 없음"])
                problems = client.get(f"/api/runs/{run_id}/problems").json()["groups"]
            messages = {item["message"] for group in problems for item in group["items"]}
            self.assertEqual(messages, {"다음 1개 항목은 확인했으나 증거에서 해당 기록을 찾지 못했습니다: 브라우저(캐시·WebCache 포함).", "Unlisted sentence.", "History: 다른 프로그램이나 Windows가 쓰고 있어 열지 못한 파일. 다시 실행하세요."})
            self.assertEqual(store.get(run_id).summary["warnings"][0]["message"], english)


if __name__ == "__main__":
    unittest.main()
