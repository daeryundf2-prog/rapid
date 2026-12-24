"""A case DB that cannot be read stops a submission; its marked items are never left out as if there were none."""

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
from rapidtriage.core.case_db.reading import CaseDatabaseUnreadableError
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.review_submission import review_mark_bookmarks
from rapidtriage.core.source_handling import acquisition_records
from tests import no_browser  # noqa: F401


class UnreadableCaseDatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        source = self.base / "source"
        source.mkdir()
        for name in ("memo1.txt", "memo2.txt"):
            (source / name).write_text(f"합성 메모 {name}", encoding="utf-8")
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_DISABLE_AUTH": "1"}):
            self.client = TestClient(create_app(RunJobStore()), base_url="http://127.0.0.1:8765")
        self.addCleanup(self.client.close)
        run = self.client.post(
            "/api/runs", json={"root": str(source), "mode": "fraud", "output_dir": str(self.base / "out"), "wait": True}
        ).json()
        self.assertEqual(run["status"], "completed", run.get("error"))
        self.run_url = f"/api/runs/{run['run_id']}"
        handle = self.client.post(f"{self.run_url}/case-db/ensure", json={}).json()
        self.database = Path(handle["database"])
        marked = self.client.post(
            "/api/case-db/review-batch",
            json={
                "database": handle["database"],
                "case_id": handle["case_id"],
                "run_id": run["run_id"],
                "targets": [{"collection": "files", "locator": "/candidates/0"}],
                "status": "relevant",
                "include_in_report": True,
                "note": "판정 메모",
            },
        )
        self.assertEqual(marked.status_code, 200, marked.text)
        bookmark = {"source": "files", "pointer": "/candidates/1", "include_in_report": True, "note": "북마크 메모"}
        self.assertEqual(self.client.post(f"{self.run_url}/bookmarks", json=bookmark).status_code, 200)

    def damage(self) -> None:
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        data = self.database.read_bytes()
        self.database.write_bytes(data[: len(data) // 2])

    def test_report_bundle_and_manifest_are_refused_with_the_reason(self) -> None:
        report = self.client.post(f"{self.run_url}/case-report", json={})
        self.assertIn("판정 메모", report.json()["markdown"])
        self.damage()

        for answer in (
            self.client.post(f"{self.run_url}/case-report", json={}),
            self.client.post(f"{self.run_url}/reviewer-bundle", json={}),
            self.client.get(f"{self.run_url}/submission-manifest"),
        ):
            self.assertEqual(answer.status_code, 409, answer.text)
            self.assertIn("케이스 DB를 읽지 못해", answer.json()["detail"])

    def test_no_records_and_unreadable_records_are_told_apart(self) -> None:
        missing = self.base / "none.db"
        empty = self.base / "empty.db"
        with closing(sqlite3.connect(empty)) as connection:
            connection.execute("CREATE TABLE other (id INTEGER)")
        for database in (missing, empty):
            self.assertEqual(review_mark_bookmarks(database, "c", {}, output_dir=self.base), [])
            self.assertEqual(acquisition_records(database, "c"), [])
        self.damage()
        with self.assertRaises(CaseDatabaseUnreadableError):
            review_mark_bookmarks(self.database, "c", {}, output_dir=self.base)
        with self.assertRaises(CaseDatabaseUnreadableError):
            acquisition_records(self.database, "c")


if __name__ == "__main__":
    unittest.main()
