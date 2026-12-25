"""The metadata of one file does not name files of another case the same server hashed."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core import hash_cache
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "source-metadata-scope-test-token"


class SourceMetadataScopeTests(unittest.TestCase):
    def test_source_metadata_names_no_file_of_another_case(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        evidence, output, other = base / "evidence", base / "out", base / "other"
        evidence.mkdir()
        output.mkdir()
        (evidence / "memo.txt").write_text("memo", encoding="utf-8")
        summary = {"root": str(evidence), "output_dir": str(output), "mode": "fraud", "outputs": {}}
        (output / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        store = RunJobStore()
        run_id = store.import_completed_run(output).run_id
        other.mkdir()
        for number in range(2):
            (other / f"other-case-secret-{number}.txt").write_text("same bytes", encoding="utf-8")
        run_files_scan(other, categories=["documents"])
        self.assertTrue(any("other-case-secret" in key[0] for key in hash_cache._HASH_CACHE))
        client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(client.close)
        answer = client.get(f"/api/runs/{run_id}/source-metadata", params={"path": str(evidence / "memo.txt"), "hash": True})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertNotIn("other-case-secret", answer.text)


if __name__ == "__main__":
    unittest.main()
