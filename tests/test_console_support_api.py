"""What the API tells the console about failed and partial runs, report templates and the bundle's hash."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.run_problems import build_run_problems, problem_level_counts
from rapidtriage.core.bundle import archive_sha256_path, recorded_archive_sha256
from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest
from rapidtriage.core.timeline.timezones import evidence_display_zone
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir


def plan(*tasks: dict[str, object]) -> dict[str, object]:
    return {"outcome": "partial", "groups": [{"id": "g", "label": "그룹", "tasks": list(tasks)}]}


def task(label: str, status: str, **fields: object) -> dict[str, object]:
    return {"id": label, "label": label, "status": status, **fields}


class ConsoleSupportTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()

    def job(self, status: str, **fields: object) -> RunJob:
        request = RunRequest(root=str(self.base), mode="fraud", output_dir=str(self.base / "out"))
        return RunJob(run_id="synthetic", request=request, status=status, **fields)

    def test_a_partial_run_names_the_unfinished_steps_and_who_stopped_them(self) -> None:
        by_error = self.job("completed", summary={"plan": plan(task("이벤트 로그", "partial"), task("파일", "completed"))})
        failure = by_error.to_dict()["failure"]
        self.assertEqual(failure["code"], "partial_result")
        self.assertEqual(failure["cause"], "‘이벤트 로그’ 단계를 끝까지 처리하지 못해 이 단계의 흔적이 일부만 있습니다.")
        self.assertIn("처리 문제", failure["action"])

        stopped = task("브라우저", "cancelled", requested_by={"actor": "web"})
        by_examiner = self.job("completed", summary={"plan": plan(stopped)}).to_dict()["failure"]
        self.assertIn("사용자가 멈춘", by_examiner["action"])

    def test_runs_without_a_recorded_failure(self) -> None:
        self.assertEqual(self.job("failed", error="boom").to_dict()["failure"]["code"], "not_recorded")
        self.assertEqual(self.job("interrupted").to_dict()["failure"]["code"], "interrupted")
        self.assertIsNone(self.job("cancelled").to_dict()["failure"])
        (self.base / "out").mkdir()
        (self.base / "out" / "rapidtriage-run-summary.json").write_text("{}", encoding="utf-8")
        self.assertIsNone(self.job("completed", summary={"plan": {"outcome": "complete"}}).to_dict()["failure"])

    def test_a_derived_failure_is_not_saved_as_a_recorded_one(self) -> None:
        self.assertIsNone(RunJob.from_record(self.job("interrupted").to_record()).failure)

    def imported(self) -> tuple[RunJobStore, RunJob]:
        out = self.base / "out"
        out.mkdir()
        browser = out / "rapidtriage-artifacts-browser.json"
        errors = [{"message": "synthetic", "truncated_row_errors": 4}, {"message": "synthetic 2"}]
        browser.write_text(json.dumps({"parser_errors": errors}), encoding="utf-8")
        summary = out / "rapidtriage-run-summary.json"
        summary.write_text(json.dumps({
            "mode": "fraud", "root": str(self.base), "output_dir": str(out),
            "outputs": {"summary": str(summary), "artifacts_browser": str(browser)},
            "steps": [
                {"name": "artifacts-browser", "status": "completed", "parser_error_count": 6},
                {"name": "docs", "status": "failed"},
                {"name": "carve", "status": "skipped"},
            ],
            "warnings": [
                {"step": "docs", "level": "warning", "message": "상한/절단 적용: 합성"},
                {"step": "docs", "level": "notice", "message": "합성 알림"},
                {"step": "eventlog", "level": "failed", "message": "합성 누락"},
            ],
            "silent_failure_detection": {"checks": [{"id": "eventlog-parsed", "level": "failed", "message": "합성"}]},
        }), encoding="utf-8")
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        return store, store.import_completed_run(out)

    def test_the_run_list_counts_problems_as_the_problem_list_does(self) -> None:
        store, job = self.imported()
        client = TestClient(create_app(store, require_auth=False))
        listed = client.get("/api/runs").json()["runs"][0]["problem_counts"]
        shown = build_run_problems(store, job.run_id)
        self.assertEqual(listed, {level: shown["by_level"][level] for level in ("error", "warning")})
        self.assertEqual(shown["total"], sum(group["count"] for group in shown["groups"]))
        self.assertEqual(listed, {"error": 9, "warning": 1})
        self.assertEqual(problem_level_counts({}), {"error": 0, "warning": 0})

    def test_the_run_list_names_the_evidence_zone_the_console_shows_times_in(self) -> None:
        out = self.base / "out"
        out.mkdir()
        summary = out / "rapidtriage-run-summary.json"
        zone = {"name": "Korea Standard Time", "utc_offset": "+09:00", "bias_minutes": -540}
        summary.write_text(json.dumps({
            "mode": "fraud", "root": str(self.base), "output_dir": str(out),
            "outputs": {"summary": str(summary)}, "steps": [],
            "disclosures": {"timezone": {"evidence_timezone": zone}},
        }), encoding="utf-8")
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        store.import_completed_run(out)
        listed, = TestClient(create_app(store, require_auth=False)).get("/api/runs").json()["runs"]
        self.assertEqual(listed["evidence_timezone"], "Asia/Seoul")

        def shown(name: str, offset: str) -> str | None:
            return evidence_display_zone({"disclosures": {"timezone": {"evidence_timezone": {"name": name, "utc_offset": offset}}}})

        # WHY: evidence acquired in January reports ActiveTimeBias -660; a July wall clock is still UTC+10 in Sydney.
        sydney = shown("AUS Eastern Standard Time", "+11:00")
        self.assertEqual(sydney, "Australia/Sydney")
        july = dt.datetime(2024, 7, 1, 10, 0, tzinfo=ZoneInfo(sydney))
        self.assertEqual(july.astimezone(dt.timezone.utc).isoformat(), "2024-07-01T00:00:00+00:00")
        self.assertEqual(shown("Israel Standard Time", "+03:00"), "Asia/Jerusalem")
        # WHY: an unknown Windows zone name must not become a fixed-offset zone that ignores daylight saving in evidence times.
        self.assertIsNone(shown("Synthetic Standard Time", "+09:00"))
        self.assertIsNone(evidence_display_zone({"disclosures": {"timezone": {"evidence_timezone": None}}}))

    def test_a_failed_run_without_results_is_explained_in_korean(self) -> None:
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        store._jobs["synthetic"] = self.job("failed", error="[Errno 28] No space left on device")
        message = build_run_problems(store, "synthetic")["groups"][0]["items"][0]["message"]
        self.assertNotIn("Errno", message)
        self.assertRegex(message, "[가-힣]")

    def test_the_expert_template_states_its_limits(self) -> None:
        client = TestClient(create_app(RunJobStore(), require_auth=False))
        templates = {item["id"]: item for item in client.get("/api/case-report/templates").json()["templates"]}
        self.assertIn("legal-handoff", templates)
        self.assertIn("감정서", templates["korean-expert"]["name"])
        self.assertTrue(any("서명" in limit for limit in templates["korean-expert"]["limits"]))
        for item in templates.values():
            self.assertTrue(item["scope"] and item["limits"], item["id"])

    def test_the_recorded_bundle_hash_is_read_from_the_file_beside_the_zip(self) -> None:
        archive = self.base / "bundle.zip"
        archive.write_bytes(b"synthetic")
        self.assertIsNone(recorded_archive_sha256(archive))
        digest = hashlib.sha256(b"synthetic").hexdigest()
        archive_sha256_path(archive).write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
        self.assertEqual(recorded_archive_sha256(archive), digest)
        archive_sha256_path(archive).write_text("", encoding="utf-8")
        self.assertIsNone(recorded_archive_sha256(archive))


if __name__ == "__main__":
    unittest.main()
