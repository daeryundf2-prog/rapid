"""Rows a result file no longer gives are counted as unread, never shown as an exact smaller number."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.artifact_filter import filter_across_kinds
from rapidtriage.api.app.triage_flags import kind_rows_for_flags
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

    def test_a_sorted_list_of_a_cut_artifact_file(self) -> None:
        records = self.output / "artifacts" / "rapidtriage-artifacts-email.jsonl"
        lines = records.read_bytes().splitlines(keepends=True)

        def answer(sort: str, params: dict[str, str]) -> tuple[int, object, object, object]:
            for _attempt in range(200):
                page, rows = self.page(sort=sort, **params)
                if page["sort"]["status"] != "building":
                    break
                time.sleep(0.05)
            # WHY: a field that cannot be sorted falls back to record order, which has to count the lost evidence rows as well.
            self.assertEqual(page["sort"]["status"], "ready" if sort == "timestamp" else "unsupported")
            pagination = page["pagination"]
            return len(rows), page["matched"], pagination.get("truncated", False), pagination.get("unreadable_rows")

        cases = [(sort, params) for sort in ("timestamp", "path")
                 for params in ({}, {"q": "s"}, {"path_contains": "mail"}, {"artifact_type": "email-message"})]
        for sort, params in cases:
            count, *rest = answer(sort, params)
            self.assertEqual(rest, [count, False, None], (sort, params))
        damaged = b"".join([lines[0], b"{broken\n", *lines[2:]])
        for name, content, lost in (("cut", lines[0] + lines[1][:40], len(lines) - 1), ("damaged row", damaged, 1)):
            records.write_bytes(content)
            for sort, params in cases:
                with self.subTest(name, sort=sort, params=params):
                    _count, *rest = answer(sort, params)
                    self.assertEqual(rest, [None if params else len(lines), True, lost])

    def test_flagged_rows_that_are_gone_leave_the_count_open(self) -> None:
        records = self.output / "artifacts" / "rapidtriage-artifacts-email.jsonl"
        payload_path = records.with_suffix(".json")
        payload = json.loads(payload_path.read_text(encoding="utf-8"))
        flagged = list(range(payload["record_count"]))
        join = SimpleNamespace(require_index=lambda: SimpleNamespace(matching=lambda *_args: flagged))

        def across(limit: int, after: str | None = None) -> dict[str, object]:
            rows_for, recorded_for = kind_rows_for_flags(join, SimpleNamespace(rule_ids=None, grade=None))
            return filter_across_kinds(
                [("email", payload, payload_path)], path_contains=None, artifact_types=None, offset=0, limit=limit,
                after=after, rows_for=rows_for, recorded_for=recorded_for,
            )["cross_kind"]

        whole = across(50)
        self.assertEqual((whole["matched"], whole.get("unreadable_rows")), (len(flagged), None))
        lines = records.read_bytes().splitlines(keepends=True)
        records.write_bytes(b"".join([lines[0], b"{broken\n", *lines[2:-1]]))
        first = across(2)
        last = across(50, first["next_after"])
        self.assertEqual((last["matched"], last["unreadable_rows"], last["truncated"]), (None, 2, True))
        records.unlink()
        self.assertEqual((across(50)["matched"], across(50)["unreadable_rows"]), (None, len(flagged)))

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
