"""Rows a result file no longer gives are counted as unread, never shown as an exact smaller number."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from tests import no_browser  # noqa: F401


class UnreadRowsTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        source = base / "source"
        source.mkdir()
        for index in range(4):
            (source / f"mail{index}.eml").write_text(
                f"From: a{index}@example.com\nTo: b@example.com\nSubject: s{index}\nDate: Mon, 01 Jan 2024 00:00:0{index} +0000\n\n계약서\n",
                encoding="utf-8",
            )
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_DISABLE_AUTH": "1"}):
            self.client = TestClient(create_app(RunJobStore()), base_url="http://127.0.0.1:8765")
        self.addCleanup(self.client.close)
        self.output = base / "out"
        run = self.client.post(
            "/api/runs", json={"root": str(source), "mode": "fraud", "output_dir": str(self.output), "wait": True}
        ).json()
        self.assertEqual(run["status"], "completed", run.get("error"))
        self.run_url = f"/api/runs/{run['run_id']}"

    def page(self, **params: object) -> tuple[dict[str, object], list[object]]:
        page = self.client.get(f"{self.run_url}/artifacts", params={"kind": "email", "limit": 50, **params}).json()["artifacts"]["email"]
        return page, page["artifacts"]

    def test_a_cut_artifact_file(self) -> None:
        records = self.output / "artifacts" / "rapidtriage-artifacts-email.jsonl"
        lines = records.read_bytes().splitlines(keepends=True)
        whole, rows = self.page()
        self.assertEqual((len(rows), whole["pagination"].get("unreadable_rows")), (len(lines), None))
        records.write_bytes(lines[0] + lines[1][:40])

        page, rows = self.page()
        self.assertEqual((len(rows), page["pagination"]["unreadable_rows"], page["pagination"]["truncated"]), (1, len(lines) - 1, True))
        page, rows = self.page(q="s")
        self.assertEqual((len(rows), page["matched"], page["pagination"]["unreadable_rows"]), (1, None, len(lines) - 1))
        across = self.client.get(f"{self.run_url}/artifacts", params={"limit": 50, "q": "s"}).json()["cross_kind"]
        self.assertEqual((across["matched"], across["unreadable_rows"], across["truncated"]), (None, len(lines) - 1, True))

    def test_an_analysis_without_its_rows_file(self) -> None:
        started = self.client.post(f"{self.run_url}/analyses", json={"kind": "carve", "options": {}}).json()["analysis_id"]
        url = f"{self.run_url}/analyses/{started}"
        for _attempt in range(100):
            if self.client.get(url).json()["status"] not in {"queued", "running"}:
                break
            time.sleep(0.05)
        folder = self.output / "analyses" / started
        rows = [{"artifact_type": "carve-row", "path": str(index), "details": {"signature_kind": "jpeg"}} for index in range(3)]
        (folder / "rows.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        for path in folder.glob("*.json"):
            state = json.loads(path.read_text(encoding="utf-8"))
            if "row_count" in state:
                path.write_text(json.dumps({**state, "row_count": 3}), encoding="utf-8")
        self.assertEqual(len(self.client.get(f"{url}/rows").json()["rows"]), 3)
        (folder / "rows.jsonl").write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")
        for params in ({}, {"signature_kind": "jpeg"}):
            answer = self.client.get(f"{url}/rows", params=params).json()
            self.assertEqual((len(answer["rows"]), answer["pagination"]["unreadable_rows"]), (1, 2))
        (folder / "rows.jsonl").unlink()

        answer = self.client.get(f"{url}/rows")

        self.assertEqual(answer.status_code, 404)
        self.assertIn("3행을 확인할 수 없습니다", answer.json()["detail"])

    def test_a_search_names_the_outputs_it_could_not_read(self) -> None:
        for path in self.output.glob("rapidtriage-case.db*"):
            path.unlink()
        whole = self.client.get(f"{self.run_url}/search", params={"keyword": "계약서"}).json()
        self.assertTrue(whole["summary"]["match_count"])
        self.assertFalse(any("읽지 못한" in warning for warning in whole["warnings"]))
        docs = self.output / "rapidtriage-docs.json"
        docs.write_bytes(docs.read_bytes()[:200])

        for expected in ("scan", "fts"):
            found = self.client.get(f"{self.run_url}/search", params={"keyword": "계약서", "source": "documents"}).json()
            self.assertEqual((found["backend"], found["summary"]["match_count"]), (expected, 0))
            self.assertTrue(any("docs" in warning and "읽지 못한" in warning for warning in found["warnings"]), found["warnings"])
            self.client.post(f"{self.run_url}/case-db/ensure", json={})


if __name__ == "__main__":
    unittest.main()
