from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore, RunRequest
from rapidtriage.core.jobs.execution import execute_run_request
from rapidtriage.core.search_index import build_inputs, staleness
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "token-1234567890"
PREFIX = "\\\\?\\"


@unittest.skipUnless(os.name == "nt", "only Windows spells a path with this prefix")
class ExtendedOutputPathTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.evidence, self.output = self.folder / "evidence", self.folder / "case" / "run"
        self.evidence.mkdir()
        (self.evidence / "memo.txt").write_text("contract zebrafish signed", encoding="utf-8")

    def test_a_case_folder_made_while_the_run_looks_for_its_own(self) -> None:
        import ntpath

        look = ntpath._getfinalpathname

        def make_the_case_folder(path: str) -> str:
            try:
                return look(path)
            except OSError:
                self.output.parent.mkdir(exist_ok=True)
                raise

        with patch.object(ntpath, "_getfinalpathname", make_the_case_folder):
            self.assertTrue(str(self.output.resolve()).startswith(PREFIX), "Path.resolve() keeps the prefix here")
        self.output.parent.rmdir()
        with patch.object(ntpath, "_getfinalpathname", make_the_case_folder):
            summary = execute_run_request(RunRequest(root=str(self.evidence), mode="fraud", output_dir=str(self.output)))
        self.assertNotIn(PREFIX, json.dumps(summary, ensure_ascii=False).replace("\\\\", "\\"))

    def test_a_run_kept_with_the_prefix_opens_and_its_documents_are_indexed(self) -> None:
        state = self.folder / "state" / "runs.json"
        store = RunJobStore(state_path=state)
        job = store.submit(RunRequest(root=str(self.evidence), mode="fraud", output_dir=str(self.output)))
        store._executor.shutdown()
        plain = json.dumps(str(self.output.resolve()))[1:-1]
        kept = json.loads(state.read_text(encoding="utf-8"))
        record = next(item for item in kept["runs"] if item["run_id"] == job.run_id)
        record["summary"] = json.loads(json.dumps(record["summary"]).replace(plain, json.dumps(PREFIX)[1:-1] + plain))
        state.write_text(json.dumps(kept), encoding="utf-8")

        store = RunJobStore(state_path=state)
        self.addCleanup(store._executor.shutdown)
        with TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}, base_url="http://127.0.0.1:8000") as client:
            run = f"/api/runs/{job.run_id}"
            problems = client.get(f"{run}/problems", params={"limit": 5})
            self.assertEqual(problems.status_code, 200, problems.text)
            self.assertEqual(client.post(f"{run}/search/index/build", json={}).status_code, 202)
            deadline = time.monotonic() + 60
            while (index := client.get(f"{run}/search/index").json())["status"] in {"none", "building"}:
                self.assertLess(time.monotonic(), deadline)
            self.assertEqual((index["status"], index["skipped"]), ("ready", {}))
            self.assertEqual(client.post(f"{run}/search/query", json={"q": "zebrafish"}).json()["page"]["total"], 1)


class UnreadDocumentTests(unittest.TestCase):
    def test_an_index_without_the_text_of_documents_says_how_many(self) -> None:
        meta = {"summary": {"skipped": {build_inputs.DOC_BODY_UNAVAILABLE_SKIP: 14}}}
        with tempfile.TemporaryDirectory() as folder:
            reasons = staleness.stale_reasons(meta, {}, Path(folder))
        self.assertTrue(any("본문을 읽지 못해" in reason and "14개" in reason for reason in reasons), reasons)


if __name__ == "__main__":
    unittest.main()
