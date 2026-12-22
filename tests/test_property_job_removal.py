"""Run removal must preserve active output claims and remove exactly the selected terminal job (PR #163)."""

import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.core import jobs


class JobRemovalProperties(unittest.TestCase):
    @settings(max_examples=8, derandomize=True, database=None, deadline=None)
    @given(st.lists(st.integers(0, 20), min_size=2, max_size=4, unique=True), st.data())
    def test_terminal_removal_preserves_other_jobs_and_output_files(self, numbers, data):
        order = data.draw(st.permutations(numbers))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = jobs.RunJobStore()
            pending = {}
            with patch.object(jobs.store, "execute_run_request", return_value={}):
                try:
                    for number in numbers:
                        output = root / str(number)
                        output.mkdir()
                        (output / "marker").write_bytes(bytes([number]))
                        job = store.submit(jobs.RunRequest(root=str(root), mode="fraud", output_dir=str(output)))
                        store.completion_future(job.run_id).result(timeout=3)
                        pending[number] = job.run_id
                    for number in order:
                        run_id = pending.pop(number)
                        store.remove(run_id)
                        self.assertEqual({job.run_id for job in store.list()}, set(pending.values()))
                        self.assertEqual((root / str(number) / "marker").read_bytes(), bytes([number]))
                finally:
                    store._executor.shutdown()

    @settings(max_examples=6, derandomize=True, database=None, deadline=None)
    @given(st.permutations((0, 1, 2)))
    def test_active_jobs_retain_their_futures_and_claims_in_any_removal_order(self, order):
        entered, release = threading.Event(), threading.Event()

        def execute(*args, **kwargs):
            entered.set()
            if not release.wait(timeout=3):
                raise TimeoutError("the test did not release the worker")
            return {}

        with tempfile.TemporaryDirectory() as temp:
            store = jobs.RunJobStore(max_workers=1)
            with patch.object(jobs.store, "execute_run_request", side_effect=execute):
                try:
                    outputs = [Path(temp) / str(index) for index in range(3)]
                    running = [store.submit(jobs.RunRequest(root=temp, mode="fraud", output_dir=str(path)))
                               for path in outputs]
                    self.assertTrue(entered.wait(timeout=3))
                    for index in order:
                        job = running[index]
                        future = store.completion_future(job.run_id)
                        self.assertEqual(job.status, "running" if index == 0 else "queued")
                        with self.assertRaises(jobs.RunControlConflict):
                            store.remove(job.run_id)
                        self.assertIs(store.completion_future(job.run_id), future)
                        self.assertEqual(store.busy_output_dir_job(outputs[index]), job.run_id)
                    self.assertEqual(store.removed_runs(), [])
                    release.set()
                    for job in running:
                        store.completion_future(job.run_id).result(timeout=3)
                finally:
                    release.set()
                    store._executor.shutdown()

    def test_failed_removal_assertion_drains_the_queue_inside_the_mock(self):
        property_test = self.test_active_jobs_retain_their_futures_and_claims_in_any_removal_order
        with (
            patch.object(jobs.store, "execute_run_request", return_value={}) as escaped,
            patch.object(jobs.RunJobStore, "remove", return_value=None),
        ):
            with self.assertRaisesRegex(AssertionError, "RunControlConflict not raised"):
                property_test.hypothesis.inner_test(self, [0, 1, 2])
            escaped.assert_not_called()
