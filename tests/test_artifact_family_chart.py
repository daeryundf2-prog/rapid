"""The family bars count the same (kind, record_index) rows the artifact grid can open."""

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


class ArtifactFamilyChartTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        run_dir = Path(temp.name)
        seen = {"artifact_type": "browser-visit", "details": {"timestamp": "2025-05-26T01:00:00Z"}}
        self.records = run_dir / "records.jsonl"
        self.records.write_text(
            "\n".join([json.dumps(seen), "[]", "{invalid", json.dumps(seen), '{"artifact_type":"synthetic-unknown"}']),
            encoding="utf-8",
        )
        outputs = {
            # The preview and cached type counts deliberately differ from the available records.
            "artifacts_first": {
                "artifacts": [{"artifact_type": "media-video"}],
                "summary": {"artifact_type_counts": {"media-video": 99}},
                "record_count": 99, "records_file": self.records.name,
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
                self.assertEqual(page["matched"], len(ids))
                return ids
            self.assertNotEqual(params.get("after"), page["next_after"])
            params["after"] = page["next_after"]

    def test_family_counts_and_drilldowns_share_every_record_identity(self):
        chart = self.get_json("artifact-family-counts", {})
        members = {
            "browser-visit": [("first", 0), ("first", 2), ("second", 0)],
            "__unclassified__": [("first", 3), ("second", 2)],
            "prefetch-file": [("second", 1)],
        }
        self.assertEqual(chart["total_rows"], 6)
        self.assertEqual([f["id"] for f in chart["families"]], list(members))
        for family in chart["families"]:
            with self.subTest(family=family["id"]):
                rows = self.grid_ids([family["id"]])
                self.assertEqual(rows, members[family["id"]])
                self.assertEqual(family["count"], len(rows))
        self.assertEqual(chart["unclassified_types"], [
            {"artifact_type": None, "count": 1}, {"artifact_type": "synthetic-unknown", "count": 1},
        ])
        self.assertEqual(self.grid_ids(["__unclassified__", "prefetch-file"]),
                         [("first", 3), ("second", 1), ("second", 2)])

    def test_filtered_counts_keep_same_date_bounds_as_grid(self):
        scope = {"from": "2025-05-26", "to": "2025-05-26", "tz": "Asia/Seoul"}
        chart = self.get_json("artifact-family-counts", scope)
        self.assertEqual(chart["total_rows"], 2)
        self.assertEqual(chart["families"], [{"id": "browser-visit", "label": "브라우저 방문", "count": 2}])
        self.assertEqual(self.grid_ids(["browser-visit"], **scope), [("first", 0), ("first", 2)])
        scope["from"] = scope["to"] = "2026-01-01"
        self.assertEqual(self.get_json("artifact-family-counts", scope),
                         {"total_rows": 0, "families": [], "unclassified_types": []})

    def test_declined_scope_and_missing_source_cannot_look_like_zero_rows(self):
        self.assertEqual(self.client.get(f"{self.base}/artifact-family-counts", params={"q": "text"}).status_code, 422)
        self.assertEqual(self.client.get(f"{self.base}/artifacts", params={"catalog_family": "unknown", "limit": 1}).status_code, 422)
        self.records.unlink()
        self.assertEqual(self.client.get(f"{self.base}/artifact-family-counts").status_code, 404)
