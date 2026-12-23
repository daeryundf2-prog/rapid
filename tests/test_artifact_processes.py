"""``RAPIDTRIAGE_ARTIFACT_PROCESSES=1``: providers in worker processes give the rows threads give."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import zlib
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import run
from rapidtriage.core.run.artifact_processes import ARTIFACT_PROCESSES_ENV

FIXTURES = Path(__file__).parent / "fixtures"
CANCELLED_KIND = "eventlog"
CANCEL_WAIT_SECONDS = 60


def collect_once_cancel_arrives(input_root, *, kind, rule_set, records_path, collector_options):
    """Worker entry of the cancel test: the cancelled provider starts only after the parent's
    cancel request reached this process (bounded wait), every other provider at once."""
    from rapidtriage.core.run import artifact_processes

    if kind == CANCELLED_KIND:
        artifact_processes._CANCEL_EVENTS[kind].wait(CANCEL_WAIT_SECONDS)
    return artifact_processes.collect_in_worker(
        input_root, kind=kind, rule_set=rule_set, records_path=records_path, collector_options=collector_options
    )


def end_process_in_one_collector(input_root, *, kind, rule_set, records_path, collector_options):
    """Worker entry of the crash test: the worker of one provider ends the way a native crash ends it."""
    from rapidtriage.core.run import artifact_processes

    if kind == CANCELLED_KIND:
        os._exit(3)
    return artifact_processes.collect_in_worker(
        input_root, kind=kind, rule_set=rule_set, records_path=records_path, collector_options=collector_options
    )


def end_worker_at_start(*_args):
    """Pool initializer of a PC that ends every worker process before it can collect."""
    os._exit(3)


def artifact_rows(output: Path) -> Counter[tuple[str, str, str, str, bytes]]:
    con = sqlite3.connect(f"file:{(output / 'rapidtriage-case.db').as_posix()}?mode=ro", uri=True)
    try:
        rows = con.execute("select parser_name, artifact_type, title, summary, data_blob, data_codec from artifact")
        return Counter(
            (parser, kind, title or "", summary or "", zlib.decompress(blob) if codec == "zlib" else bytes(blob or b""))
            for parser, kind, title, summary, blob, codec in rows
        )
    finally:
        con.close()


class ArtifactProcessTests(unittest.TestCase):
    def run_mode(self, work: Path, name: str, processes: bool) -> Counter:
        output = work / name
        env = {"RAPIDTRIAGE_COLLECTION_INDEX": "1", ARTIFACT_PROCESSES_ENV: "1" if processes else ""}
        pools: list[object] = []
        real_pool = run.artifact_collection.ProcessPoolExecutor

        def counting_pool(*args, **kwargs):
            pool = real_pool(*args, **kwargs)
            pools.append(pool)
            return pool

        with patch.dict(os.environ, env), patch.object(run.artifact_collection, "artifact_scheduler_workers", lambda _kinds: 2), patch.object(
            run.artifact_collection, "ProcessPoolExecutor", counting_pool
        ):
            run.run_triage_mode(work / "evidence", mode="fraud", output_dir=output, read_only=True, overwrite=True)
        self.assertEqual(len(pools), 1 if processes else 0)
        return artifact_rows(output)

    def test_worker_processes_collect_the_rows_threads_collect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            shutil.copytree(FIXTURES, work / "evidence")
            threads = self.run_mode(work, "threads", processes=False)
            processes = self.run_mode(work, "processes", processes=True)
        self.assertTrue(threads)
        self.assertEqual(processes, threads)

    def test_a_cancel_request_reaches_the_provider_in_its_worker_process(self) -> None:
        from rapidtriage.core.run.progress import RunProgress

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            shutil.copytree(FIXTURES, work / "evidence")
            output = work / "out"
            env = {"RAPIDTRIAGE_COLLECTION_INDEX": "1", ARTIFACT_PROCESSES_ENV: "1"}
            with patch.dict(os.environ, env), patch.object(run.artifact_collection, "artifact_scheduler_workers", lambda _kinds: 2), patch.object(
                run.artifact_collection, "collect_in_worker", collect_once_cancel_arrives
            ), patch.object(RunProgress, "task_cancel_requested", lambda _self, task_id: task_id == CANCELLED_KIND):
                run.run_triage_mode(work / "evidence", mode="fraud", output_dir=output, read_only=True, overwrite=True)
            statuses = {
                kind: json.loads((output / "artifacts" / f"rapidtriage-artifacts-{kind}.json").read_text(encoding="utf-8"))[
                    "summary"
                ].get("collection_status")
                for kind in (CANCELLED_KIND, "windows-registry")
            }
        self.assertEqual(statuses[CANCELLED_KIND], "cancelled-partial")
        self.assertNotEqual(statuses["windows-registry"], "cancelled-partial")

    def collect(self, work: Path, name: str, **patches: object) -> dict[str, dict[str, object]]:
        shutil.copytree(FIXTURES, work / "evidence", dirs_exist_ok=True)
        output = work / name
        with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1", ARTIFACT_PROCESSES_ENV: "1"}), patch.multiple(
            run.artifact_collection, artifact_scheduler_workers=lambda _kinds: 2, **patches
        ):
            run.run_triage_mode(work / "evidence", mode="fraud", output_dir=output, read_only=True, overwrite=True)
        prefix = "rapidtriage-artifacts-"
        return {
            path.stem.removeprefix(prefix): json.loads(path.read_text(encoding="utf-8"))
            for path in (output / "artifacts").glob(f"{prefix}*.json")
        }

    def test_a_worker_that_dies_fails_its_own_collector_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            whole = self.collect(work, "whole")
            crashed = self.collect(work, "crashed", collect_in_worker=end_process_in_one_collector)
            leftovers = [path.name for path in (work / "crashed" / "artifacts").iterdir() if path.name.endswith(".tmp")]
        self.assertEqual(crashed.keys(), whole.keys())
        self.assertIn("ended unexpectedly", json.dumps(crashed.pop(CANCELLED_KIND)))
        whole.pop(CANCELLED_KIND)
        counts = {kind: payload["summary"]["artifact_count"] for kind, payload in whole.items()}
        self.assertTrue(any(counts.values()))
        self.assertEqual({kind: payload["summary"]["artifact_count"] for kind, payload in crashed.items()}, counts)
        self.assertEqual(leftovers, [])

    def test_a_pc_that_starts_no_worker_collects_on_threads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            whole = self.collect(work, "whole")
            threads = self.collect(work, "threads", init_artifact_worker=end_worker_at_start)
        self.assertEqual(
            {kind: payload["summary"]["artifact_count"] for kind, payload in threads.items()},
            {kind: payload["summary"]["artifact_count"] for kind, payload in whole.items()},
        )


if __name__ == "__main__":
    unittest.main()
