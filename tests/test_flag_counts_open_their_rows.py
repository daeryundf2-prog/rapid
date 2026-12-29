from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app, triage_flags
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "token-1234567890"
RULE = "antiforensics.tool_present"


class FlagCountTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        evidence, self.output = Path(folder.name) / "evidence", Path(folder.name) / "out"
        for name in ("Program Files/VeraCrypt/VeraCrypt.exe", "Users/kim/Downloads/VeraCrypt Setup 1.26.7.exe", "Users/kim/Documents/a.txt"):
            (evidence / name).parent.mkdir(parents=True, exist_ok=True)
            (evidence / name).write_bytes(b"MZ" + bytes(2000))
        run_triage_mode(evidence, mode="fraud", output_dir=self.output)
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        self.client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}, base_url="http://127.0.0.1:8000")
        self.addCleanup(self.client.close)
        self.run = self.client.post("/api/runs/import", json={"output_dir": str(self.output)}).json()["run_id"]
        triage_flags.clear_flags_index_cache()

    def rows_of(self, route: dict[str, object]) -> int:
        scope = {"scope": "inventory"} if route.get("category") == "inventory" else {}
        body = self.client.get(f"/api/runs/{self.run}/{route['collection']}", params={"flag": route["flags"], "limit": 5, **scope}).json()
        if route["collection"] == "artifacts":
            return int(body["cross_kind"]["matched"])
        return int(body["matched"] if "matched" in body else body["pagination"]["matched"])

    def check(self) -> int:
        lines = [line for line in self.client.get(f"/api/runs/{self.run}/briefing").json()["lines"] if (line["route"] or {}).get("flags")]
        files = 0
        for line in lines:
            with self.subTest(line["text"]):
                self.assertEqual(self.rows_of(line["route"]), int(re.search(r"(\d+)건", line["text"])[1]))
            files += line["route"]["collection"] == "files"
        section = self.client.get(f"/api/runs/{self.run}/tree").json()["flags"]
        rule = next(item for item in section["by_rule"] if item["id"] == RULE)
        self.assertEqual(sum(rule["rows"].values()), rule["count"])
        self.assertEqual(sum(sum(grades.values()) for grades in section["by_grade_list"].values()), section["total"])
        return files

    def test_every_line_opens_as_many_rows_as_it_counts(self) -> None:
        self.assertGreater(self.check(), 0)

    def test_so_does_a_set_that_an_earlier_version_wrote(self) -> None:
        for path in self.output.glob("analyses/*/summary.json"):
            summary = json.loads(path.read_text(encoding="utf-8"))
            summary.pop("by_rule_list", None)
            path.write_text(json.dumps(summary), encoding="utf-8")
        triage_flags.invalidate_flag_sources()
        self.assertGreater(self.check(), 0)


if __name__ == "__main__":
    unittest.main()
