"""``GET /api/runs/{id}/report-summary``: the 보고 page's checklist, export cap and preview in one read."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

if HAS_FASTAPI:
    from rapidtriage.core.jobs import RunJobStore
    from tests.test_rapidtriage_api import api_test_client

# WHY: (artifact id, verdict, in the report, who set the verdict): the board checklist's cases.
MARKS = [
    ("1", "relevant", True, "kim"),
    ("2", "relevant", False, "web-ui"),
    ("3", "needs-review", True, "local-user"),
    ("4", "excluded", False, "kim"),
    # WHY: a report-only mark has no verdict: nobody to name.
    ("5", None, True, ""),
]


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class ReportSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.client = api_test_client(RunJobStore())
        sample = self.client.post(
            "/api/sample-case/run", json={"output_dir": str(Path(self.temp.name) / "sample"), "read_only": True}
        )
        self.assertEqual(sample.status_code, 201, sample.text)
        self.run_id = sample.json()["run"]["run_id"]
        counts = self.client.get(f"/api/runs/{self.run_id}/review-counts").json()
        self.database = Path(counts["database"])
        for target_id, status, included, reviewer in MARKS:
            body = {
                "database": counts["database"],
                "case_id": counts["case_id"],
                "targets": [{"target_type": "artifact", "target_id": target_id}],
                "include_in_report": included,
                "reviewer": reviewer,
                "note": f"합성 메모 {target_id}",
            }
            if status:
                body["status"] = status
            response = self.client.post("/api/case-db/review-batch", json=body)
            self.assertEqual(response.status_code, 200, response.text)
        bookmark = self.client.post(
            f"/api/runs/{self.run_id}/bookmarks",
            json={"source": "files", "pointer": "/candidates/0", "include_in_report": True, "note": "합성 북마크"},
        )
        self.assertEqual(bookmark.status_code, 200, bookmark.text)
        self.case_json = Path(bookmark.json()["case_path"])

    def tearDown(self) -> None:
        self.client.close()
        self.temp.cleanup()

    def summary(self, **params: object):
        return self.client.get(f"/api/runs/{self.run_id}/report-summary", params=params)

    def test_tallies_match_the_board_reading_and_carry_the_server_cap(self) -> None:
        payload = self.summary().json()
        self.assertEqual(
            {key: payload[key] for key in ("included", "included_bookmarks", "relevant_left_out", "unnamed", "unnamed_included")},
            {"included": 4, "included_bookmarks": 1, "relevant_left_out": 1, "unnamed": 2, "unnamed_included": 1},
        )
        self.assertEqual(payload["max_items"], 5000)
        # WHY: the 검토 panel's 판정자 filter reads these instead of loading every mark ("" = nobody named).
        self.assertEqual(
            sorted((entry["reviewer"], entry["count"]) for entry in payload["reviewers"]), [("", 2), ("kim", 2)]
        )
        counts = self.client.get(f"/api/runs/{self.run_id}/review-counts").json()
        self.assertEqual((counts["report_candidates"], counts["report_max_items"]), (4, 5000))

    def test_preview_is_the_boards_included_rows_in_board_order_and_only_that_many(self) -> None:
        board = self.client.get(f"/api/runs/{self.run_id}/review-map", params={"limit": 50000}).json()
        included = [mark for mark in board["marks"] if mark["include_in_report"]]
        payload = self.summary(preview=2).json()
        self.assertEqual(payload["preview"]["marks"], included[:2])
        self.assertEqual(payload["preview"]["bookmarks"], [])
        self.assertEqual(payload["included"], 4)
        full = self.summary(preview=10).json()["preview"]
        self.assertEqual(full["marks"], included)
        self.assertEqual([item["note"] for item in full["bookmarks"]], ["합성 북마크"])

    def test_unreadable_review_sources_are_errors_not_zero(self) -> None:
        self.case_json.write_text("{", encoding="utf-8")
        self.assertEqual(self.summary().status_code, 409)
        self.case_json.unlink()
        self.database.write_bytes(b"not a sqlite database" * 64)
        response = self.summary()
        self.assertEqual(response.status_code, 503, response.text)
        self.assertIn("판정 목록을 읽지 못했습니다", response.json()["detail"])

    def test_review_counts_unreadable_review_sources_are_errors_not_zero(self) -> None:
        url = f"/api/runs/{self.run_id}/review-counts"
        self.case_json.write_text("{", encoding="utf-8")
        self.assertEqual(self.client.get(url).status_code, 409)
        self.case_json.chmod(0)
        try:
            response = self.client.get(url)
        finally:
            self.case_json.chmod(0o600)
        self.assertEqual(response.status_code, 503, response.text)
        self.assertIn("사례 파일을 읽지 못했습니다", response.json()["detail"])
        self.case_json.unlink()
        self.database.write_bytes(b"not a sqlite database" * 64)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 503, response.text)
        self.assertIn("판정 목록을 읽지 못했습니다", response.json()["detail"])


if __name__ == "__main__":
    unittest.main()
