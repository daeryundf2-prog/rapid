"""The saved run list (``runs.json``): failed writes, damaged files and imports that must not touch it."""

from __future__ import annotations

import errno
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore, RunRequest
from rapidtriage.core.jobs import store as store_module
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

RUN = "rapidtriage.core.jobs.store.execute_run_request"
WRITE = "rapidtriage.core.jobs.store.write_text_atomic"


def disk_full(*_args: object, **_kwargs: object) -> None:
    raise OSError(errno.ENOSPC, "synthetic")


class RunListTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.state = self.base / "state" / "runs.json"
        self.state.parent.mkdir()

    def store(self) -> RunJobStore:
        store = RunJobStore(max_workers=1, state_path=self.state)
        self.addCleanup(store._executor.shutdown, wait=True)
        return store

    def request(self, name: str = "out") -> RunRequest:
        return RunRequest(root=str(self.base), mode="fraud", output_dir=str(self.base / name))

    def finish(self, store: RunJobStore, run_id: str) -> BaseException | None:
        return store.completion_future(run_id).exception(timeout=30)

    def saved_ids(self) -> list[str]:
        return [run["run_id"] for run in json.loads(self.state.read_text(encoding="utf-8"))["runs"]]

    def corrupt_files(self) -> list[Path]:
        return [path for path in self.state.parent.iterdir() if re.fullmatch(r"runs\.json\.corrupt-\d{8}-\d{6}(-\d+)?", path.name)]


class FailedWriteTests(RunListTests):
    def test_a_run_whose_first_write_fails_is_rolled_back_and_the_folder_stays_free(self) -> None:
        store = self.store()
        with mock.patch(WRITE, disk_full), self.assertRaises(OSError):
            store.submit(self.request())
        self.assertEqual(store.list(), [])
        with mock.patch(RUN, return_value={}):
            job = store.submit(self.request())
            self.assertIsNone(self.finish(store, job.run_id))
        self.assertEqual(self.saved_ids(), [job.run_id])

    def test_a_failed_resume_does_not_leave_a_retry_in_the_old_runs_history(self) -> None:
        self.state.write_text(json.dumps({"runs": [{
            "run_id": "old", "status": "interrupted", "request": self.request().to_dict()
        }]}), encoding="utf-8")
        store = self.store()
        old = store.get("old")
        before, write = self.state.read_bytes(), store_module.write_text_atomic

        def full_on_retry(path: Path, text: str, **options: object) -> None:
            if len(json.loads(text)["runs"]) > 1:
                disk_full()
            write(path, text, **options)

        with mock.patch(WRITE, full_on_retry), mock.patch(RUN) as run, self.assertRaises(OSError):
            store.retry("old", resume=True)
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual(store.list(), [old])
        self.assertEqual([item["event_type"] for item in old.transition_log], ["job-created"])
        self.assertIsNone(old.retried_by)
        self.assertIsNone(old.superseded_by)
        run.assert_not_called()

    def test_a_worker_refusing_new_jobs_leaves_no_queued_run(self) -> None:
        store = self.store()
        store._executor.shutdown()
        with self.assertRaises(RuntimeError):
            store.submit(self.request())
        self.assertIsNone(store.busy_output_dir_job(self.base / "out"))
        self.assertEqual(store.list(), [])
        self.assertEqual(self.store().list(), [])

    def test_the_api_answers_a_failed_first_write_with_the_cause(self) -> None:
        store = self.store()
        client = TestClient(create_app(store, require_auth=False))
        evidence = self.base / "evidence"
        evidence.mkdir()
        with mock.patch(WRITE, disk_full):
            response = client.post(
                "/api/runs", json={"root": str(evidence), "mode": "fraud", "output_dir": str(self.base / "out")}
            )
        self.assertEqual(response.status_code, 500, response.text)
        self.assertEqual(response.json()["failure"]["code"], "disk_full")
        self.assertEqual(client.get("/api/runs").json()["runs"], [])

    def test_a_run_never_stays_running_when_its_start_cannot_be_saved(self) -> None:
        store = self.store()
        real, calls = store_module.write_text_atomic, []

        def fail_after_the_first(path: Path, text: str, **options: object) -> None:
            calls.append(path)
            disk_full() if len(calls) > 1 else real(path, text, **options)

        with mock.patch(WRITE, fail_after_the_first), mock.patch(RUN) as run:
            job = store.submit(self.request())
            self.assertIsInstance(self.finish(store, job.run_id), OSError)
        run.assert_not_called()
        self.assertEqual(job.status, "failed")
        self.assertEqual(job.failure["code"], "disk_full")
        self.assertIn("job-state-save-failed", [entry["event_type"] for entry in job.transition_log])

    def test_a_step_that_cannot_be_saved_does_not_stop_a_working_run(self) -> None:
        store = self.store()
        real, calls = store_module.write_text_atomic, []

        def fail_once_while_the_run_works(path: Path, text: str, **options: object) -> None:
            calls.append(path)
            disk_full() if len(calls) == 3 else real(path, text, **options)

        with mock.patch(WRITE, fail_once_while_the_run_works), mock.patch(RUN, return_value={}):
            job = store.submit(self.request())
            self.assertIsNone(self.finish(store, job.run_id))
        self.assertEqual(job.status, "completed")
        self.assertIn("job-state-save-failed", [entry["event_type"] for entry in job.transition_log])
        self.assertEqual(json.loads(self.state.read_text(encoding="utf-8"))["runs"][0]["status"], "completed")

    def test_a_running_run_is_cancelled_when_the_list_cannot_be_saved(self) -> None:
        store = self.store()
        started, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def work(*_args: object, **_kwargs: object) -> dict[str, object]:
            started.set()
            release.wait(30)
            return {}

        with mock.patch(RUN, work):
            job = store.submit(self.request())
            self.assertTrue(started.wait(30))
            with mock.patch(WRITE, disk_full):
                store.cancel(job.run_id)
            release.set()
            self.finish(store, job.run_id)
        self.assertIn("cancel_all", "".join(path.read_text(encoding="utf-8") for path in (self.base / "out").iterdir()))

    def test_a_finished_run_stays_finished_when_only_the_list_cannot_be_saved(self) -> None:
        store = self.store()

        def finish_on_a_full_disk(*_args: object, **_kwargs: object) -> dict[str, object]:
            patcher = mock.patch(WRITE, disk_full)
            patcher.start()
            self.addCleanup(patcher.stop)
            return {"mode": "fraud"}

        with mock.patch(RUN, finish_on_a_full_disk):
            job = store.submit(self.request())
            self.assertIsNone(self.finish(store, job.run_id))
        self.assertEqual(job.status, "completed")

    def test_a_failed_write_keeps_the_previous_file_whole(self) -> None:
        store = self.store()
        with mock.patch(RUN, return_value={}):
            self.finish(store, store.submit(self.request()).run_id)
        before = self.state.read_bytes()
        with mock.patch("rapidtriage.core.audit.os.fsync", disk_full), self.assertRaises(OSError):
            store.submit(self.request("other"))
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual([path.name for path in self.state.parent.iterdir()], ["runs.json"])


class DamagedListTests(RunListTests):
    def test_a_damaged_list_is_kept_aside_and_reported(self) -> None:
        for name, content in {
            "cut": b'{"version": 1, "runs": [{"run_id": "a',
            "not-utf8": b"\xff\xfe\x00\x01",
            "empty": b"",
            "wrong-shape": b'{"version": 1, "runs": "none"}',
        }.items():
            with self.subTest(name):
                self.state.write_bytes(content)
                before = set(self.corrupt_files())
                store = self.store()
                (kept,) = set(self.corrupt_files()) - before
                self.assertEqual(kept.read_bytes(), content)
                self.assertFalse(self.state.exists())
                (notice,) = store.state_notices
                self.assertIn(str(kept), notice)
                self.assertRegex(notice, "손상")

    def test_the_doctor_page_shows_the_notice(self) -> None:
        self.state.write_bytes(b"{")
        client = TestClient(create_app(self.store(), require_auth=False))
        checks = {check["name"]: check for check in client.get("/api/doctor").json()["checks"]}
        self.assertEqual(checks["run-list"]["status"], "warn")
        self.assertIn("runs.json.corrupt-", checks["run-list"]["summary"])

    def test_one_damaged_record_does_not_lose_the_others(self) -> None:
        good = {"run_id": "good", "status": "completed", "request": {"root": "x", "mode": "fraud"}}
        self.state.write_text(json.dumps({"runs": [good, "damaged", {**good, "retry_attempt": "x"}]}), encoding="utf-8")
        content = self.state.read_bytes()
        store = self.store()
        self.assertEqual([job.run_id for job in store.list()], ["good"])
        (kept,) = self.corrupt_files()
        self.assertEqual(kept.read_bytes(), content)
        self.assertIn("1건", store.state_notices[0])
        self.assertEqual([job.run_id for job in self.store().list()], ["good"])
        self.assertEqual(self.corrupt_files(), [kept])

    def test_identical_legacy_records_without_timestamps_are_one_run(self) -> None:
        record = {"run_id": "same", "status": "completed", "request": {"root": "자료", "mode": "fraud"}}
        self.state.write_text(json.dumps({"runs": [record, record]}), encoding="utf-8")
        store = self.store()
        self.assertEqual([job.run_id for job in store.list()], ["same"])
        self.assertEqual(store.state_notices, ())

    def test_a_conflicting_id_never_replaces_another_run_on_restart(self) -> None:
        good = {"run_id": "good", "status": "running", "request": {"root": "가", "mode": "fraud"}}
        other = {"run_id": "same", "status": "completed", "request": {"root": "나", "mode": "fraud"}}
        records = [other, good, {**other, "request": {"root": "다", "mode": "fraud"}}]
        original = json.dumps({"version": 1, "runs": records}).encode()
        self.state.write_bytes(original)
        store = self.store()
        self.assertEqual([(job.run_id, job.status) for job in store.list()], [("good", "interrupted")])
        self.assertIn("1건", store.state_notices[0])
        (kept,) = self.corrupt_files()
        self.assertEqual(kept.read_bytes(), original)
        self.assertEqual(self.saved_ids(), ["good"])

    def test_an_overflow_in_one_record_does_not_prevent_reopening_the_rest(self) -> None:
        original = b'{"runs":[{"run_id":"ok","status":"completed"},{"run_id":"broken","retry_attempt":1e400}]}'
        self.state.write_bytes(original)
        self.assertEqual([job.run_id for job in self.store().list()], ["ok"])
        (kept,) = self.corrupt_files()
        self.assertEqual(kept.read_bytes(), original)

    def test_a_list_that_cannot_be_read_or_moved_is_never_overwritten(self) -> None:
        self.state.write_bytes(b"{ damaged")
        locked = PermissionError(errno.EACCES, "synthetic")
        for target in ("rename", "read_bytes"):
            with self.subTest(target), mock.patch.object(store_module, "STATE_READ_RETRY_SECONDS", 0):
                with mock.patch.object(Path, target, side_effect=locked):
                    store = self.store()
                with mock.patch(RUN, return_value={}):
                    job = store.submit(self.request())
                    self.finish(store, job.run_id)
                self.assertEqual(job.status, "completed")
                self.assertEqual(self.state.read_bytes(), b"{ damaged")
                self.assertIn("저장하지 않습니다", store.state_notices[0])

    def test_a_locked_list_does_not_let_a_new_run_replace_registered_files(self) -> None:
        out = self.base / "out"
        out.mkdir()
        docs = out / "docs.json"
        docs.write_bytes(b'{"documents":["old"]}')
        summary = {"output_dir": str(out), "outputs": {"docs": str(docs)}}
        (out / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        first = self.store().import_completed_run(out)
        with mock.patch.object(RunJobStore, "_read_state_bytes", side_effect=PermissionError("locked")):
            locked = self.store()

        def rewrite(request, *, on_output_claimed, **kwargs):
            on_output_claimed(out)
            docs.write_bytes(b'{"documents":["new"]}')
            return summary

        with mock.patch(RUN, rewrite):
            job = locked.submit(self.request())
            self.assertIsInstance(self.finish(locked, job.run_id), store_module.RunControlConflict)
        self.assertEqual(self.store().read_output(first.run_id, "docs"), {"documents": ["old"]})

    def test_a_normal_or_missing_list_reports_nothing(self) -> None:
        self.assertEqual(self.store().state_notices, ())
        self.state.write_text(json.dumps({"runs": []}), encoding="utf-8")
        self.assertEqual(self.store().state_notices, ())


class CommandLineTests(RunListTests):
    def test_another_command_leaves_a_running_servers_list_alone(self) -> None:
        running = {"run_id": "live", "status": "running", "request": {"root": "x", "mode": "fraud"}}
        self.state.write_text(json.dumps({"runs": [running]}), encoding="utf-8")
        content = self.state.read_bytes()
        environment = {
            **os.environ, "RAPIDTRIAGE_STATE_PATH": str(self.state), "RAPIDTRIAGE_TELEMETRY": "off",
            "RAPIDTRIAGE_LOG_DIR": str(self.base / "logs"),
        }
        subprocess.run(
            [sys.executable, "-m", "rapidtriage", "keyword-packs", "--json"],
            env=environment, check=True, capture_output=True, timeout=120,
        )
        self.assertEqual(self.state.read_bytes(), content)


if __name__ == "__main__":
    unittest.main()
