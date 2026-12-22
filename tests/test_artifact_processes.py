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


if __name__ == "__main__":
    unittest.main()
