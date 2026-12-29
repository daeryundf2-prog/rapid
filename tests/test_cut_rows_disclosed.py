"""A records file cut between two rows is valid JSON Lines; the recorded row count tells what was not read."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient
from openpyxl import load_workbook

from rapidtriage.api.app import create_app
from rapidtriage.api.app.runops import build_run_artifact_export
from rapidtriage.core.jobs import RunJobStore
from tests import no_browser  # noqa: F401

MAILS = 6


class CutRowsTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        source = base / "source"
        source.mkdir()
        for index in range(MAILS):
            (source / f"mail{index}.eml").write_text(
                f"From: a{index}@example.com\nTo: b@example.com\nSubject: subject{index}\n"
                f"Date: Mon, 01 Jan 2024 00:00:0{index} +0000\n\nbody\n",
                encoding="utf-8",
            )
        self.output = base / "out"
        self.store = RunJobStore()
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_DISABLE_AUTH": "1"}):
            self.client = TestClient(create_app(self.store), base_url="http://127.0.0.1:8765")
        self.addCleanup(self.client.close)
        run = self.client.post(
            "/api/runs", json={"root": str(source), "mode": "fraud", "output_dir": str(self.output), "wait": True}
        ).json()
        self.assertEqual(run["status"], "completed", run.get("error"))
        self.run_id = run["run_id"]
        self.url = f"/api/runs/{self.run_id}"
        self.records = self.output / "artifacts" / "rapidtriage-artifacts-email.jsonl"

    def cut_between_rows(self) -> tuple[int, int]:
        lines = self.records.read_bytes().splitlines(keepends=True)
        self.records.write_bytes(b"".join(lines[: len(lines) // 2]))
        return len(lines), len(lines) - len(lines) // 2

    def build_index(self) -> dict[str, object]:
        self.assertEqual(self.client.post(f"{self.url}/search/index/build", json={}).status_code, 202)
        deadline = time.monotonic() + 60
        while (state := self.client.get(f"{self.url}/search/index").json())["status"] in {"none", "building"}:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.1)
        return state

    def query(self) -> dict[str, object]:
        return self.client.post(f"{self.url}/search/query", json={"q": "subject*"}).json()

    def test_the_search_index(self) -> None:
        self.assertEqual(self.build_index()["status"], "ready")
        whole = self.query()
        self.assertEqual((whole["page"]["total_exact"], whole["index"]["stale_reasons"]), (True, []))
        _recorded, missing = self.cut_between_rows()

        state = self.build_index()

        self.assertEqual((state["status"], state.get("swap_error"), state["last_build"]["status"]), ("stale", None, "completed"), state)
        self.assertIn(f"email {missing}행", " ".join(state["stale_reasons"]))
        cut = self.query()
        self.assertFalse(cut["page"]["total_exact"])
        self.assertIn(f"email {missing}행", " ".join(cut["query"]["parsed"]["warnings"]))
        count = self.client.post(f"{self.url}/search/count", json={"terms": [{"label": "x", "q": "subject*"}]}).json()
        self.assertFalse(count["items"][0]["count_exact"])

    def test_import_scan_and_export_cover(self) -> None:
        def scan() -> str:
            for path in self.output.glob("rapidtriage-case.db*"):
                path.unlink()
            return " ".join(self.client.get(f"{self.url}/search", params={"keyword": "subject", "source": "artifacts"}).json()["warnings"])

        def cover() -> str:
            workbook = load_workbook(build_run_artifact_export(self.store, self.run_id, generated_by=None)["output"], read_only=True)
            try:
                return " ".join(str(cell) for row in workbook.worksheets[0].iter_rows(values_only=True) for cell in row if cell)
            finally:
                workbook.close()

        def imported() -> object:
            return self.client.post(f"{self.url}/case-db/ensure", json={}).json()["import_result"].get("unread_outputs")

        self.assertEqual((scan(), imported()), ("", None))
        self.assertNotIn("행만 읽음", cover())
        recorded, missing = self.cut_between_rows()

        self.assertIn("rapidtriage-artifacts-email.json", scan())
        self.assertEqual(imported(), ["artifacts_email"])
        self.assertIn(f"email: 기록된 {recorded}행 중 {recorded - missing}행만 읽음", cover())


if __name__ == "__main__":
    unittest.main()
