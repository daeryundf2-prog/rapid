"""Run records, exports and collection outputs that lost, hid or misattributed evidence (synthetic inputs)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import (
    jobs,
)
from rapidtriage.core.jobs import RunJobStore, RunRequest


class FolderCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()


class RunListTests(FolderCase):
    def setUp(self) -> None:
        super().setUp()
        self.state = self.root / "state" / "runs.json"
        self.state.parent.mkdir()
        runner = mock.patch("rapidtriage.core.jobs.store.execute_run_request", return_value={"outputs": {}})
        self.execute = runner.start()
        self.addCleanup(runner.stop)

    def request(self, name: str) -> RunRequest:
        return RunRequest(root=str(self.root), mode="hacking", output_dir=str(self.root / name))

    def run_one(self, store: RunJobStore, name: str) -> jobs.RunJob:
        job = store.submit(self.request(name))
        store.completion_future(job.run_id).result(timeout=30)
        return job

    def test_a_failed_save_does_not_leave_a_queued_run_or_a_busy_folder(self) -> None:
        store = RunJobStore(state_path=self.state)
        with mock.patch.object(store, "_write_state_locked", side_effect=OSError(28, "No space left")), self.assertRaises(OSError):
            store.submit(self.request("a"))
        self.assertEqual(store.list(), [])
        self.assertIsNone(store.busy_output_dir_job(self.root / "a"))

    def test_cancelling_a_finished_run_records_nothing(self) -> None:
        store = RunJobStore()
        job = self.run_one(store, "a")
        before = len(job.transition_log)
        store.cancel(job.run_id)
        self.assertEqual((job.status, job.cancellation_requested, len(job.transition_log)), ("completed", False, before))


if __name__ == "__main__":
    unittest.main()
