"""A run is in the case DB as a whole or not at all, and only once."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.case_db import CaseDatabase, open_case_database
from rapidtriage.core.case_db.database.run_import import RunImports
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.search import load_run_summary
from tests import no_browser  # noqa: F401

COUNTED = ("evidence_source", "file_record", "indexed_document")


class WholeRunImportTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        source = self.base / "source"
        source.mkdir()
        for index in range(3):
            (source / f"memo{index}.txt").write_text(f"계약서 {index}", encoding="utf-8")
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_DISABLE_AUTH": "1"}):
            self.client = TestClient(create_app(RunJobStore()), base_url="http://127.0.0.1:8765", raise_server_exceptions=False)
        self.addCleanup(self.client.close)
        run = self.client.post(
            "/api/runs", json={"root": str(source), "mode": "fraud", "output_dir": str(self.base / "out"), "wait": True}
        ).json()
        self.assertEqual(run["status"], "completed", run.get("error"))
        self.run_id = run["run_id"]
        self.database = self.base / "out" / "rapidtriage-case.db"
        for path in self.database.parent.glob("rapidtriage-case.db*"):
            path.unlink()

    def ensure(self):
        return self.client.post(f"/api/runs/{self.run_id}/case-db/ensure", json={})

    def search(self) -> dict[str, object]:
        return self.client.get(f"/api/runs/{self.run_id}/search", params={"keyword": "계약서"}).json()

    def counts(self) -> tuple[int, ...]:
        with closing(sqlite3.connect(self.database)) as connection:
            return tuple(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in COUNTED)

    def test_an_import_that_stops_leaves_nothing_and_the_next_request_imports_all(self) -> None:
        full = sqlite3.OperationalError("database or disk is full")
        with mock.patch.object(RunImports, "_import_docs", side_effect=full):
            self.assertEqual(self.ensure().status_code, 500)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.search()["summary"]["match_count"], 3)

        answer = self.ensure().json()

        self.assertTrue(answer["imported"])
        self.assertEqual(self.counts(), (1, 3, 3))
        self.assertEqual(self.search()["summary"]["match_count"], 3)
        self.assertFalse(self.ensure().json()["imported"])

    def test_requests_at_the_same_time_import_once(self) -> None:
        answers: list[object] = []
        threads = [threading.Thread(target=lambda: answers.append(self.ensure())) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual([answer.status_code for answer in answers], [200] * 4)
        self.assertEqual(sum(answer.json()["imported"] for answer in answers), 1)
        self.assertEqual(self.counts(), (1, 3, 3))

    def leave_a_stopped_import(self) -> dict[str, str]:
        """The rows a version that committed every phase left when it stopped before the documents."""
        summary = load_run_summary(self.base / "out")
        case_id = f"run-{self.run_id}"
        database = open_case_database(self.database)
        database.create_case(case_id=case_id)
        source_id = database._insert_evidence_source(case_id, summary)
        database._import_files(case_id, source_id, summary["outputs"], hash_files=False)
        self.assertEqual(self.counts(), (1, 3, 0))
        return {"database": str(self.database), "case_id": case_id}

    def case_search(self, handle: dict[str, str]) -> tuple[int, bool]:
        """Hits on the three files, and whether the answer says that an import did not finish."""
        found = self.client.post("/api/case-db/search", json={**handle, "keywords": ["memo"], "sources": ["files"]}).json()
        return found["summary"]["match_count"], any("가져오기가 끝나지 않은" in warning for warning in found["warnings"])

    def test_a_stopped_import_of_an_earlier_version_is_completed_and_keeps_its_verdicts(self) -> None:
        handle = self.leave_a_stopped_import()
        self.assertEqual((self.search()["backend"], self.search()["summary"]["match_count"]), ("scan", 3))
        self.assertEqual(self.case_search(handle), (3, True))
        marked = self.client.post(
            "/api/case-db/review-batch",
            json={
                "database": handle["database"], "case_id": handle["case_id"], "run_id": self.run_id, "note": "판정 메모",
                "targets": [{"collection": "files", "locator": "/candidates/1"}], "status": "relevant", "include_in_report": True,
            },
        )
        self.assertEqual(marked.status_code, 200, marked.text)

        answer = self.ensure().json()

        self.assertTrue(answer["imported"])
        self.assertEqual(answer["import_result"]["review_marks"], [{"linked": 1, "not_linked": []}])
        self.assertEqual((self.search()["backend"], self.search()["summary"]["match_count"]), ("fts", 3))
        self.assertEqual(self.case_search(handle), (3, False))
        marks = self.client.get(f"/api/runs/{self.run_id}/review-map").json()["marks"]
        self.assertEqual([(mark["locator"], mark["note"]) for mark in marks], [("/candidates/1", "판정 메모")])
        report = self.client.post(f"/api/runs/{self.run_id}/case-report", json={})
        self.assertIn("판정 메모", report.json().get("markdown", report.text))

    def test_a_worker_import_that_stops_leaves_nothing(self) -> None:
        records = self.base / "worker.jsonl"
        records.write_text("", encoding="utf-8")
        database = CaseDatabase(self.base / "worker.db")
        with mock.patch.object(RunImports, "_import_worker_jsonl_records", side_effect=OSError("stopped")), self.assertRaises(OSError):
            database.import_worker_jsonl(records, case_id="C-1")
        self.assertEqual(database.list_cases(), [])


if __name__ == "__main__":
    unittest.main()
