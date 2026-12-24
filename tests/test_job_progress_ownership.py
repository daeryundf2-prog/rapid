"""A queued or running job serves only the progress its own run wrote, not an earlier run's in the same folder."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest
from rapidtriage.core.run.plan import build_run_plan
from rapidtriage.core.run.progress import RunProgress


class JobProgressOwnershipTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name).resolve() / "out"
        self.out.mkdir()
        earlier = RunProgress(self.out, heartbeat_interval=0)
        earlier.start(stage="files")
        earlier.set_plan(build_run_plan(mode="hacking"))
        earlier.task_finished("files", status="completed")
        earlier.finish(status="cancelled")
        self.store = RunJobStore(max_workers=1)
        self.request = RunRequest(root=temp.name, mode="hacking", output_dir=str(self.out), resume=True)

    def add_job(self, run_id: str, status: str, created_at: str) -> None:
        self.store._jobs[run_id] = RunJob(run_id=run_id, request=self.request, status=status, created_at=created_at)

    def test_a_job_submitted_after_the_progress_file_was_started_does_not_serve_it(self) -> None:
        for status in ("queued", "running"):
            with self.subTest(status):
                self.add_job(status, status, "2999-01-01T00:00:00+00:00")
                self.assertIsNone(self.store.progress_view(status))
                self.assertIsNone(self.store.plan_view(status))
                self.assertEqual(self.store.provisional_outputs(status), {})

    def test_a_job_whose_run_started_the_progress_file_serves_it(self) -> None:
        self.add_job("own", "running", "2000-01-01T00:00:00+00:00")
        self.assertIsNotNone(self.store.progress_view("own"))
        self.assertIn("files", self.store.provisional_outputs("own"))

    def test_a_finished_job_still_serves_the_folder_progress(self) -> None:
        self.add_job("done", "cancelled", "2999-01-01T00:00:00+00:00")
        self.assertIsNotNone(self.store.progress_view("done"))


if __name__ == "__main__":
    unittest.main()
