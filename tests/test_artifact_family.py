"""``catalog_family`` lists the (kind, record_index) rows of a parser-type family, under the other conditions."""

from __future__ import annotations

import json
import secrets
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir


class ArtifactFamilyFilterTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        run_dir = Path(temp.name)
        seen = {"artifact_type": "browser-visit", "details": {"timestamp": "2025-05-26T01:00:00Z"}}
        records = run_dir / "records.jsonl"
        self.records = records
        records.write_text(
            "\n".join([json.dumps(seen), "[]", "{invalid", json.dumps(seen), '{"artifact_type":"synthetic-unknown"}']),
            encoding="utf-8",
        )
        outputs = {
            # The preview and cached type counts deliberately differ from the available records.
            "artifacts_first": {
                "artifacts": [{"artifact_type": "media-video"}],
                "summary": {"artifact_type_counts": {"media-video": 99}},
                "record_count": 99, "records_file": records.name,
            },
            "artifacts_second": {
                "artifacts": [
                    {"artifact_type": "mobile-browser", "details": {"timestamp": "2025-06-02T01:00:00Z"}},
                    {"artifact_type": "prefetch-file"},
                    {"path": "synthetic"},
                ],
            },
        }
        paths = {}
        for name, payload in outputs.items():
            path = run_dir / f"{name}.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            paths[name] = str(path)
        (run_dir / "rapidtriage-run-summary.json").write_text(
            json.dumps({"profile_version": "rapidtriage-run-summary-v1", "output_dir": str(run_dir), "outputs": paths}),
            encoding="utf-8",
        )
        store = RunJobStore()
        self.base = f"/api/runs/{store.import_completed_run(run_dir).run_id}"
        key = secrets.token_hex(16)
        self.client = TestClient(create_app(store, auth_token=key), headers={"X-RapidTriage-Token": key})
        self.addCleanup(self.client.close)

    def get_json(self, path, params):
        response = self.client.get(f"{self.base}/{path}", params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def grid_ids(self, families, **conditions):
        params = {"catalog_family": families, "limit": 1, "view": "list", **conditions}
        ids = []
        while True:
            page = self.get_json("artifacts", params)["cross_kind"]
            ids.extend(tuple(pair) for pair in page["order"])
            if not page["has_more"]:
                # WHY: the first output records 99 rows and its JSONL gives 3, so an exact number of matches is unknown.
                self.assertEqual((page["matched"], page["unreadable_rows"], page["truncated"]), (None, 96, True))
                return ids
            self.assertNotEqual(params.get("after"), page["next_after"])
            params["after"] = page["next_after"]

    def test_each_family_lists_its_own_records_and_no_others(self):
        members = {
            "browser-visit": [("first", 0), ("first", 2), ("second", 0)],
            "__unclassified__": [("first", 3), ("second", 2)],
            "prefetch-file": [("second", 1)],
        }
        for family, rows in members.items():
            with self.subTest(family=family):
                self.assertEqual(self.grid_ids([family]), rows)
        self.assertEqual(self.grid_ids(["__unclassified__", "prefetch-file"]),
                         [("first", 3), ("second", 1), ("second", 2)])

    def test_missing_record_stream_does_not_hide_the_other_kind(self):
        for limit in (1, 2, 3, 4, 5):
            pages = self.get_json("artifacts", {"limit": limit})["artifacts"]
            self.assertEqual(len(pages["second"]["artifacts"]), min(3, limit))
        self.records.unlink()
        pages = self.get_json("artifacts", {"limit": 3})["artifacts"]
        self.assertEqual([r["record_index"] for r in pages["second"]["artifacts"]], [0, 1, 2])
        missing = pages["first"]
        self.assertEqual(missing["artifacts"], [])
        self.assertEqual(missing["records_status"], "missing-record-stream")
        self.assertEqual(missing["record_count"], 99)
        self.assertEqual(missing["preview"], [{"artifact_type": "media-video"}])
        self.assertEqual(self.client.get(f"{self.base}/artifacts", params={"kind": "first", "limit": 1}).status_code, 404)

    def test_missing_kind_header_keeps_sibling_rows_and_cannot_claim_a_total(self):
        self.records.with_name("artifacts_first.json").unlink()
        page = self.get_json("artifacts", {"limit": 3})
        self.assertEqual([row["record_index"] for row in page["artifacts"]["second"]["artifacts"]], [0, 1, 2])
        missing = page["artifacts"]["first"]
        self.assertEqual(missing["records_status"], "missing-output")
        self.assertIsNone(missing["record_count"])
        self.assertTrue(missing["pagination"]["truncated"])
        for params in ({"path_contains": "synthetic"}, {"kind": ["first", "second"], "sort": "timestamp"}):
            with self.subTest(params=params):
                page = self.get_json("artifacts", {**params, "limit": 3, "view": "list"})
                self.assertEqual(page["artifacts"]["first"]["records_status"], "missing-output")
                cross = page["cross_kind"]
                if "sort" in params:
                    self.assertEqual(cross["sort"]["status"], "unsupported")
                self.assertIn(["second", 2], cross["order"])
                self.assertEqual(cross["missing_kinds"], ["first"])
                self.assertIsNone(cross["matched"])
                self.assertIsNone(cross["record_count"])
                self.assertTrue(cross["truncated"])
        self.assertEqual(self.client.get(f"{self.base}/artifacts", params={"kind": "first"}).status_code, 404)

    def test_a_family_combines_with_the_date_bounds(self):
        scope = {"from": "2025-05-26", "to": "2025-05-26", "tz": "Asia/Seoul"}
        self.assertEqual(self.grid_ids(["browser-visit"], **scope), [("first", 0), ("first", 2)])
        scope["from"] = scope["to"] = "2026-01-01"
        self.assertEqual(self.grid_ids(["browser-visit"], **scope), [])

    def test_an_unknown_family_is_refused(self):
        self.assertEqual(self.client.get(f"{self.base}/artifacts", params={"catalog_family": "unknown", "limit": 1}).status_code, 422)
