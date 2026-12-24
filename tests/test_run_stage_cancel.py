"""Cancelling the fingerprint, docs, files and timeline stages while they run, and resuming afterwards.

The cancel is applied from inside the stage's own file loop (the control
watcher does the same from its thread), so every test hits the middle of the
stage without depending on timing.
"""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from rapidtriage.core import hash_cache, provider_progress, read_ahead
from rapidtriage.core.docs import document_search
from rapidtriage.core.files import duplicate_groups, scan
from rapidtriage.core.provider_progress import (
    StageCancelled,
    stage_control,
    stage_tick,
)
from rapidtriage.core.run import progress as run_progress
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.incremental_indexing import fingerprint
from rapidtriage.core.run.plan import find_task
from rapidtriage.core.timeline import builder
from tests.schema_validation import validate
from tests.test_rapidtriage_run import build_run_fixture

SCHEMAS = Path(__file__).resolve().parent.parent / "rapidtriage" / "schemas"


def load_schema(name: str) -> dict:
    return load_json(SCHEMAS / name)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class StageCancelRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "case-root"
        self.root.mkdir()
        build_run_fixture(self.root)
        for index in range(6):
            (self.root / f"memo{index}.txt").write_text(f"password memo {index}", encoding="utf-8")
        self.output_dir = Path(self._tmp.name) / "run-out"

    def run_mode(self, **options: object) -> dict:
        return run_triage_mode(self.root, mode="hacking", output_dir=self.output_dir, **options)

    def output(self, name: str) -> dict:
        return load_json(self.output_dir / f"rapidtriage-{name}.json")

    def cancel_after(self, calls: int, original: Callable, request: dict) -> Callable:
        """``original``, applying ``request`` to the active run once it was called ``calls`` times."""
        seen = 0

        def wrapped(*args: object, **kwargs: object) -> object:
            nonlocal seen
            seen += 1
            if seen == calls:
                run_progress.active_run_progress(self.output_dir).apply_control(
                    {"targets": [], "actor": "cli", **request}
                )
            return original(*args, **kwargs)

        return wrapped

    def cancel_task(self, task: str) -> dict:
        return {"action": "cancel", "targets": [{"task": task}]}

    def assert_resume_completes(self, stage: str) -> dict:
        resumed = self.run_mode(resume=True)
        self.assertEqual(resumed["plan"]["outcome"], "complete")
        self.assertNotIn(stage, resumed["safety"]["reused_outputs"])
        self.assertEqual(find_task(resumed["plan"], stage)["status"], "completed")
        return resumed

    def assert_task_partial(self, summary: dict, task_id: str, kept: int) -> None:
        self.assertEqual(summary["plan"]["outcome"], "partial")
        task = find_task(summary["plan"], task_id)
        self.assertEqual((task["status"], task["artifact_count"], task["reason"]), ("partial", kept, "실행 중 취소"))
        step = next(row for row in summary["steps"] if row["name"] == task_id)
        self.assertEqual(step["status"], "partial")
        self.assertIn("실행 중 취소", step["warning_messages"][0])
        checkpoint = next(row for row in self.output("run-checkpoints")["checkpoints"] if row["stage"] == task_id)
        self.assertEqual(checkpoint["plan_status"], "partial")

    def test_docs_cancel_keeps_read_documents_and_lists_the_rest(self) -> None:
        extract = self.cancel_after(3, document_search._extract_candidate_text, self.cancel_task("docs"))
        with (
            mock.patch.object(document_search, "_extract_candidate_text", extract),
            mock.patch.object(document_search, "READERS", 1),
        ):
            summary = self.run_mode(docs_index=True)
        docs = self.output("docs")
        validate(docs, load_schema("docs.schema.json"))
        statuses = [row["text_status"] for row in docs["candidates"]]
        self.assertEqual(statuses.index("cancelled"), 3)
        self.assertEqual(set(statuses[3:]), {"cancelled"})
        self.assertEqual(docs["summary"]["unread_document_count"], len(statuses) - 3)
        self.assert_task_partial(summary, "docs", 3)
        self.assertNotIn("index", docs)
        self.assertNotIn("docs_index", summary["outputs"])
        self.assertFalse((self.output_dir / "rapidtriage-docs-index.json").exists())
        self.assertIn("docs", self.output("timeline")["partial_kinds"])
        self.assert_resume_completes("docs")
        self.assertNotIn("unread_document_count", self.output("docs")["summary"])

    def test_files_cancel_keeps_listed_files(self) -> None:
        read_ahead_files = 1
        visit = self.cancel_after(4, scan._CandidateWalk._visit_file, self.cancel_task("files"))
        with (
            mock.patch.object(scan._CandidateWalk, "_visit_file", lambda walk, *args: visit(walk, *args)),
            mock.patch.multiple(read_ahead, BATCH_ROWS=1, BATCHES_AHEAD=read_ahead_files),
        ):
            summary = self.run_mode()
        files = self.output("files")
        validate(files, load_schema("files.schema.json"))
        self.assertEqual(files["plan_status"], "partial")
        kept = len(files["candidates"]) + len(files.get("inventory") or [])
        self.assertEqual(files["summary"]["scanned_file_count"], 4 + read_ahead_files)
        self.assert_task_partial(summary, "files", kept)
        self.assert_resume_completes("files")
        self.assertGreater(self.output("files")["summary"]["scanned_file_count"], 10)

    def test_files_cancel_inside_duplicate_hashing_never_reports_unread_hashes(self) -> None:
        for name in ("a.bin", "b.bin", "c.bin"):
            (self.root / name).write_bytes(b"\x01same" * 500)
        store = self.cancel_after(1, duplicate_groups.stage_tick, self.cancel_task("files"))
        with mock.patch.object(duplicate_groups, "stage_tick", store):
            self.run_mode()
        files = self.output("files")
        validate(files, load_schema("files.schema.json"))
        self.assertGreater(files["summary"]["duplicate_hash_profile"]["skipped_cancelled_file_count"], 0)
        self.assertTrue(files["summary"]["duplicate_groups_truncated"])
        self.assertEqual(files["summary"]["duplicate_hash_profile"]["hash_error_count"], 0)

    def test_timeline_cancel_keeps_collected_events(self) -> None:
        tick = self.cancel_after(3, builder.stage_cancelled, self.cancel_task("timeline"))
        with mock.patch.object(builder, "STAGE_CHECK_EVENTS", 1), mock.patch.object(builder, "stage_cancelled", tick):
            summary = self.run_mode()
        timeline = self.output("timeline")
        validate(timeline, load_schema("timeline.schema.json"))
        self.assertGreater(len(timeline["events"]), 0)
        self.assertEqual(timeline["summary"]["event_count"], len(timeline["events"]))
        self.assert_task_partial(summary, "timeline", len(timeline["events"]))
        self.assertIn("timeline", summary["case_db"]["partial_kinds"])
        cancelled_count = len(timeline["events"])
        self.assert_resume_completes("timeline")
        self.assertGreater(len(self.output("timeline")["events"]), cancelled_count)

    def test_cancel_all_during_the_fingerprint_stops_the_run_and_a_rerun_starts_over(self) -> None:
        hashing = self.cancel_after(3, fingerprint.hash_incremental_file_content, {"action": "cancel_all"})
        with mock.patch.object(fingerprint, "hash_incremental_file_content", hashing):
            summary = self.run_mode()
        self.assertEqual(summary["plan"]["outcome"], "cancelled")
        self.assertEqual(find_task(summary["plan"], "fingerprint")["status"], "partial")
        stored = self.output("run-fingerprint")
        self.assertTrue(stored["summary"]["truncated"])
        self.assertEqual(stored["plan_status"], "partial")
        self.assertEqual(find_task(summary["plan"], "eventlog")["status"], "cancelled")
        resumed = self.assert_resume_completes("fingerprint")
        self.assertIn("not proven", resumed["safety"]["resume_disabled_reason"])

    def test_cancelled_resume_keeps_the_fingerprint_that_proves_earlier_provider_rows(self) -> None:
        self.run_mode()
        proven = self.output("run-fingerprint")
        hashing = self.cancel_after(2, fingerprint.hash_incremental_file_content, {"action": "cancel_all"})
        with mock.patch.object(fingerprint, "hash_incremental_file_content", hashing):
            self.run_mode(resume=True)
        self.assertEqual(self.output("run-fingerprint"), proven)
        resumed = self.assert_resume_completes("timeline")
        self.assertIn("artifacts-eventlog", resumed["safety"]["reused_outputs"])


class StageControlTests(unittest.TestCase):
    def test_cancel_lands_inside_one_large_file(self) -> None:
        reads = 0

        class Endless(io.RawIOBase):
            def readinto(self, buffer) -> int:
                nonlocal reads
                reads += 1
                buffer[:1024] = b"x" * 1024
                return 1024

        with stage_control(lambda: reads >= 3, lambda _message: None) as control, self.assertRaises(StageCancelled):
            hash_cache.hash_stream(Endless())
        self.assertEqual(reads, 3)
        self.assertTrue(control.interrupted)

    def test_fingerprint_drops_the_file_it_was_hashing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.txt").write_text("first", encoding="utf-8")
            (root / "b.bin").write_bytes(b"\x02" * (3 * 1024 * 1024))
            checks = 0

            def cancel() -> bool:
                """Lets both file ticks, the chunk of a.txt and the first chunk of b.bin pass."""
                nonlocal checks
                checks += 1
                return checks > 4

            with stage_control(cancel, lambda _message: None):
                payload = fingerprint.build_run_input_fingerprint(root)
        self.assertEqual([row["relative_path"] for row in payload["files"]], ["a.txt"])
        self.assertEqual(payload["files"][0]["sha256"], hashlib.sha256(b"first").hexdigest())
        self.assertTrue(payload["summary"]["truncated"])

    def test_a_cancel_after_the_last_file_leaves_the_output_complete(self) -> None:
        cancelled = threading.Event()
        with stage_control(cancelled.is_set, lambda _message: None) as control:
            self.assertFalse(stage_tick("작업 · 파일", 1))
            cancelled.set()
        self.assertFalse(control.interrupted)

    def test_messages_are_throttled_and_other_threads_are_not_cancelled(self) -> None:
        messages: list[str] = []
        clock = mock.Mock(return_value=100.0)
        with mock.patch.object(provider_progress.time, "monotonic", clock), stage_control(lambda: False, messages.append):
            for done in range(5_000):
                clock.return_value = 100.0 + done / 2_000
                stage_tick("입력 지문 계산 중 · 파일", done)
        self.assertEqual(messages, [f"입력 지문 계산 중 · 파일 {done}개" for done in ("0", "2,000", "4,000")])
        outcome: list[bool] = []
        with stage_control(lambda: True, messages.append):
            other = threading.Thread(target=lambda: outcome.append(stage_tick("다른 작업", 1)))
            other.start()
            other.join(5)
        self.assertEqual(outcome, [False])

    def test_cancel_request_stops_hashing_within_a_second(self) -> None:
        cancelled = threading.Event()

        class Slow(io.RawIOBase):
            def readinto(self, buffer) -> int:
                time.sleep(0.01)
                buffer[:1] = b"x"
                return 1

        threading.Timer(0.1, cancelled.set).start()
        started = time.monotonic()
        with stage_control(cancelled.is_set, lambda _message: None), self.assertRaises(StageCancelled):
            hash_cache.hash_stream(Slow())
        self.assertLess(time.monotonic() - started, 1.1)


if __name__ == "__main__":
    unittest.main()
