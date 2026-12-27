"""Case-DB review marks in the submission and the run validation package: the mark's own review time,
one item per evidence row across the two review stores, and the validation package's review inventory."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.runops import (
    build_run_validation_package,
    load_run_review_payload,
)
from rapidtriage.core.jobs import RunJobStore
from tests import no_browser  # noqa: F401

MARKED_AT = "2026-12-01T09:30:00+00:00"


class ReviewMarkSubmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        source = self.base / "source"
        source.mkdir()
        for name in ("memo1.txt", "memo2.txt"):
            (source / name).write_text(f"합성 메모 {name}", encoding="utf-8")
        self.store = RunJobStore()
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_DISABLE_AUTH": "1"}):
            self.client = TestClient(create_app(self.store), base_url="http://127.0.0.1:8765")
        self.addCleanup(self.client.close)
        run = self.client.post(
            "/api/runs", json={"root": str(source), "mode": "fraud", "output_dir": str(self.base / "out"), "wait": True}
        ).json()
        self.assertEqual(run["status"], "completed", run.get("error"))
        self.run_id = run["run_id"]
        self.run_url = f"/api/runs/{self.run_id}"
        self.handle = self.client.post(f"{self.run_url}/case-db/ensure", json={}).json()

    def mark(self, pointer: str, *, include_in_report: bool) -> None:
        marked = self.client.post(
            "/api/case-db/review-batch",
            json={
                "database": self.handle["database"],
                "case_id": self.handle["case_id"],
                "run_id": self.run_id,
                "targets": [{"collection": "files", "locator": pointer}],
                "status": "relevant",
                "include_in_report": include_in_report,
                "note": "판정 메모",
            },
        )
        self.assertEqual(marked.status_code, 200, marked.text)

    def date_marks(self, moment: str) -> None:
        with closing(sqlite3.connect(self.handle["database"])) as connection, connection:
            connection.execute("UPDATE review_mark SET created_at = ?, updated_at = ?", (moment, moment))

    def bookmark(self, pointer: str) -> None:
        body = {"source": "files", "pointer": pointer, "review_status": "relevant", "include_in_report": True, "note": "북마크 메모"}
        answer = self.client.post(f"{self.run_url}/bookmarks", json=body)
        self.assertEqual(answer.status_code, 200, answer.text)

    def test_mark_is_dated_by_the_case_db_not_by_the_submission(self) -> None:
        self.mark("/candidates/0", include_in_report=True)
        self.date_marks(MARKED_AT)
        first = load_run_review_payload(self.store, self.run_id)
        second = load_run_review_payload(self.store, self.run_id)
        bookmark, = first["bookmarks"]
        self.assertEqual(bookmark["review"]["reviewed_at"], MARKED_AT)
        self.assertEqual([entry["at"] for entry in bookmark["review_history"]], [MARKED_AT])
        self.assertEqual(first["bookmarks"], second["bookmarks"])

    def test_case_json_bookmark_and_mark_on_one_row_are_one_item_following_the_later(self) -> None:
        self.bookmark("/candidates/0")
        self.mark("/candidates/0", include_in_report=False)
        payload = load_run_review_payload(self.store, self.run_id)
        self.assertEqual(
            [(b["reference"]["pointer"], b["review"]["include_in_report"], b["note"]) for b in payload["bookmarks"]],
            [("/candidates/0", False, "판정 메모")],
        )
        self.assertEqual(payload["summary"]["report_item_count"], 0)

        self.date_marks("2000-01-01T00:00:00+00:00")
        payload = load_run_review_payload(self.store, self.run_id)
        self.assertEqual(
            [(b["reference"]["pointer"], b["review"]["include_in_report"], b["note"]) for b in payload["bookmarks"]],
            [("/candidates/0", True, "북마크 메모")],
        )

    def test_validation_package_counts_the_board_marks(self) -> None:
        self.mark("/candidates/0", include_in_report=True)
        review = build_run_validation_package(self.store, self.run_id)["review_status"]
        self.assertEqual((review["exists"], review["bookmark_count"], review["report_item_count"]), (True, 1, 1))
        self.assertNotIn("limitations", review)

    def test_validation_package_names_the_bookmark_ids(self) -> None:
        self.bookmark("/candidates/1")
        review = build_run_validation_package(self.store, self.run_id)["review_status"]
        expected = [b["bookmark_id"] for b in load_run_review_payload(self.store, self.run_id)["bookmarks"]]
        self.assertEqual(len(expected), 1)
        self.assertTrue(expected[0])
        self.assertEqual(review["bookmark_ids"], expected)


if __name__ == "__main__":
    unittest.main()
