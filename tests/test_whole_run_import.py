"""A run is in the case DB as a whole or not at all, and only once."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.case_db import CaseDatabase, helpers, open_case_database
from rapidtriage.core.case_db.database import evidence_reads
from rapidtriage.core.case_db.database.run_import import RunImports
from rapidtriage.core.evidence_state import NO_STATE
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

    def shared_case(self) -> tuple[CaseDatabase, dict[str, object]]:
        """A case DB that holds another case with one row to mark."""
        shared = open_case_database(self.database)
        shared.create_case(case_id="C-other")
        source_id = shared._insert_evidence_source("C-other", {"root": "C:/other"})
        shared._import_files("C-other", source_id, load_run_summary(self.base / "out")["outputs"], hash_files=False)
        with shared.connect() as connection:
            row_id = connection.execute("SELECT MIN(id) FROM file_record").fetchone()[0]
        return shared, {"case_id": "C-other", "target_type": "file_record", "target_id": str(row_id), "status": "relevant"}

    def test_a_review_mark_does_not_wait_for_the_evidence_an_import_reads(self) -> None:
        shared, mark = self.shared_case()
        marked: list[object] = []

        def extract(path: Path, kind: str) -> tuple[str, str]:
            marked.append(shared.mark_review(**mark))
            return helpers.safe_extract_text(path, kind)

        def digest(path: str) -> dict[str, str]:
            marked.append(shared.mark_review(**mark))
            return helpers.hash_existing_file(path)

        reads = "rapidtriage.core.case_db.database.evidence_reads."
        with mock.patch(reads + "safe_extract_text", extract), mock.patch(reads + "hash_existing_file", digest), mock.patch(
            "rapidtriage.core.case_db.database.case_database.CASE_DB_BUSY_TIMEOUT_SECONDS", 0.2
        ):
            self.assertTrue(self.ensure().json()["imported"])
        self.assertEqual(len(marked), 6)
        self.assertEqual(self.counts(), (2, 6, 3))
        self.assertEqual(list(self.database.parent.glob("*.texts.tmp")), [])

    def test_texts_a_killed_import_left_are_removed_by_the_next(self) -> None:
        folder = self.database.parent
        left, foreign = folder / f".{self.database.name}.{'a' * 32}.texts.tmp", folder / f".other.db.{'a' * 32}.texts.tmp"
        # WHY: a killed process leaves its evidence texts behind without closing anything.
        script = (
            "import os, sys; from pathlib import Path; from rapidtriage.core.case_db.database import evidence_reads as reads\n"
            "reads._create_held(Path(sys.argv[1])); print('ready', flush=True); sys.stdin.readline(); os._exit(1)"
        )
        foreign.write_text("other", encoding="utf-8")
        with subprocess.Popen([sys.executable, "-c", script, str(left)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as other:
            self.assertEqual(other.stdout.readline().strip(), "ready")
            if os.name != "nt":
                self.assertEqual(left.stat().st_mode & 0o777, 0o600)
            evidence_reads._remove_left_texts(self.database)
            self.assertTrue(left.exists())
            other.communicate("\n")
        self.assertTrue(left.exists())
        self.assertTrue(self.ensure().json()["imported"])
        self.assertEqual([path.name for path in folder.glob(".*.texts.tmp")], [foreign.name])

    def test_a_file_that_changes_before_its_rows_are_written_keeps_what_the_run_recorded(self) -> None:
        begin = CaseDatabase.atomic_run_import
        memo = self.base / "source" / "memo1.txt"
        recorded = hashlib.sha256(memo.read_bytes()).hexdigest()

        def changed_meanwhile(database: CaseDatabase):
            memo.write_text("고친 견적서", encoding="utf-8")
            return begin(database)

        with mock.patch.object(CaseDatabase, "atomic_run_import", changed_meanwhile):
            answer = self.ensure().json()
        self.assertTrue(answer["imported"])
        with closing(sqlite3.connect(self.database)) as connection:
            digest = connection.execute("SELECT hash_sha256 FROM file_record WHERE path LIKE '%memo1.txt'").fetchone()[0]
            bodies = {row[0] for row in connection.execute("SELECT body FROM indexed_document")}
            (audit,) = connection.execute("SELECT params_json FROM audit_event WHERE params_json LIKE '%changed_evidence%'")
        # WHY: The run identifies the scanned bytes. Later contents cannot supply hashes or search text for them.
        self.assertEqual(digest, recorded)
        self.assertEqual(bodies, {"계약서 0", "", "계약서 2"})
        self.assertEqual(json.loads(audit[0])["changed_evidence"], [str(memo)])

    def test_a_mark_that_waited_in_vain_says_what_to_do(self) -> None:
        shared, mark = self.shared_case()
        body = {
            "database": str(self.database), "case_id": "C-other", "status": "relevant",
            "targets": [{"target_type": mark["target_type"], "target_id": mark["target_id"]}],
        }
        with closing(sqlite3.connect(self.database)) as writer, mock.patch(
            "rapidtriage.core.case_db.database.case_database.CASE_DB_BUSY_TIMEOUT_SECONDS", 0.2
        ):
            writer.execute("BEGIN IMMEDIATE")
            answer = self.client.post("/api/case-db/review-batch", json=body)
        self.assertEqual(answer.status_code, 503, answer.text)
        self.assertIn("다시 저장하세요", answer.json()["detail"])
        self.assertEqual(self.client.post("/api/case-db/review-batch", json=body).status_code, 200)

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
        found = open_case_database(self.database).search_case(case_id=handle["case_id"], keywords=["memo"], sources=["files"])
        return found["summary"]["match_count"], any("가져오기가 끝나지 않은" in warning for warning in found["warnings"])

    def test_a_stopped_import_of_an_earlier_version_is_completed_and_keeps_its_verdicts(self) -> None:
        handle = self.leave_a_stopped_import()
        self.assertEqual((self.search()["backend"], self.search()["summary"]["match_count"]), ("scan", 3))
        self.assertEqual(self.case_search(handle), (3, True))
        with closing(sqlite3.connect(handle["database"])) as connection:
            [(first,)] = connection.execute("SELECT MIN(id) FROM file_record").fetchall()
        body = {
            "database": handle["database"], "case_id": handle["case_id"], "run_id": self.run_id, "note": "판정 메모",
            "targets": [{"collection": "files", "locator": "/candidates/1"}], "status": "relevant", "include_in_report": True,
        }
        self.assertEqual(self.client.post("/api/case-db/review-batch", json=body).status_code, 409)
        body["targets"] = [{"target_type": "file_record", "target_id": str(first + 1)}]
        marked = self.client.post("/api/case-db/review-batch", json=body)
        self.assertEqual(marked.status_code, 200, marked.text)

        answer = self.ensure().json()

        self.assertTrue(answer["imported"])
        (left,) = answer["import_result"]["review_marks"]["not_linked"]
        self.assertEqual(left["reason"], NO_STATE.reason)
        self.assertEqual((self.search()["backend"], self.search()["summary"]["match_count"]), ("fts", 3))
        self.assertEqual(self.case_search(handle), (3, False))
        marks = self.client.get(f"/api/runs/{self.run_id}/review-map").json()["marks"]
        self.assertEqual(marks, [])
        listed = self.client.get(f"/api/runs/{self.run_id}/earlier-decisions").json()
        self.assertEqual([(entry["note"], entry["row_now"]["locator"]) for entry in listed["entries"]], [("판정 메모", "/candidates/1")])
        report = self.client.post(f"/api/runs/{self.run_id}/case-report", json={}).json()["markdown"]
        self.assertNotIn("판정 메모", report)
        self.assertIn("이전 결과에서 한 판정과 북마크 1건", report)

    def test_a_worker_import_that_stops_leaves_nothing(self) -> None:
        records = self.base / "worker.jsonl"
        records.write_text("", encoding="utf-8")
        database = CaseDatabase(self.base / "worker.db")
        with mock.patch.object(RunImports, "_import_worker_jsonl_records", side_effect=OSError("stopped")), self.assertRaises(OSError):
            database.import_worker_jsonl(records, case_id="C-1")
        self.assertEqual(database.list_cases(), [])


if __name__ == "__main__":
    unittest.main()
