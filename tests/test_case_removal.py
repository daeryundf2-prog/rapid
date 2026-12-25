"""Removing a case takes its record and run links away; evidence, run folders, verdicts and the audit trail stay."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.test_rapidtriage_case_intake import client_for, write_run


class CaseRemovalTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()
        (self.evidence / "a.txt").write_text("synthetic", encoding="utf-8")
        self.run_dir = self.base / "run"
        write_run(self.run_dir, self.evidence)
        self.client, self.store = client_for(self.base)
        self.addCleanup(self.store._executor.shutdown)
        self.addCleanup(self.client.close)
        self.case_id = self.new_case("2026-001")
        self.run_id = self.client.post("/api/runs/import", json={"output_dir": str(self.run_dir)}).json()["run_id"]
        linked = self.client.post(f"/api/cases/{self.case_id}/runs/link", json={"run_id": self.run_id, "evidence_number": "1"})
        self.assertEqual(linked.status_code, 201, linked.text)

    def new_case(self, number: str) -> str:
        created = self.client.post("/api/cases", json={"case_number": number, "name": "synthetic"})
        self.assertEqual(created.status_code, 201, created.text)
        return created.json()["case"]["case_id"]

    def rows(self, sql: str, *params: object) -> list[tuple[object, ...]]:
        with closing(sqlite3.connect(self.base / "workspace" / "rapidtriage-cases.db")) as connection:
            return connection.execute(sql, params).fetchall()

    def files(self) -> dict[str, bytes]:
        return {str(path): path.read_bytes() for folder in (self.evidence, self.run_dir) for path in folder.rglob("*") if path.is_file()}

    def test_removal_unlinks_the_run_and_names_what_stays(self) -> None:
        self.client.post(f"/api/cases/{self.case_id}/notes", json={"text": "synthetic note"}).raise_for_status()
        other = self.new_case("2026-002")
        before = self.files()

        removed = self.client.delete(f"/api/cases/{self.case_id}", params={"actor": "kim"})
        self.assertEqual(removed.status_code, 200, removed.text)
        self.assertEqual(removed.json()["kept"], {"evidence": [str(self.evidence)], "run_folders": [str(self.run_dir)]})
        self.assertEqual(self.files(), before)
        self.assertEqual([case["case_id"] for case in self.client.get("/api/cases").json()["cases"]], [other])
        for path in ("", "/evidence", "/runs", "/notes"):
            self.assertEqual(self.client.get(f"/api/cases/{self.case_id}{path}").status_code, 404, path)
        self.assertEqual(self.client.get(f"/api/runs/{self.run_id}").status_code, 200)
        self.assertEqual(self.client.delete(f"/api/cases/{self.case_id}").status_code, 404)

        (actor, params), = self.rows("SELECT actor, params_json FROM audit_event WHERE case_id = ? AND action = 'case.removed'", self.case_id)
        record = json.loads(str(params))
        self.assertEqual((actor, record["case"]["case_number"], record["note_count"]), ("kim", "2026-001", 1))
        self.assertEqual([run["run_id"] for run in record["runs"]], [self.run_id])
        self.assertEqual(self.rows("SELECT text FROM case_note WHERE case_id = ?", self.case_id), [("synthetic note",)])
        self.assertTrue(self.rows("SELECT 1 FROM audit_event WHERE case_id = ? AND action = 'run.linked'", self.case_id))

    def test_the_number_and_the_run_can_be_used_again(self) -> None:
        self.client.delete(f"/api/cases/{self.case_id}").raise_for_status()
        again = self.new_case("2026-001")
        linked = self.client.post(f"/api/cases/{again}/runs/link", json={"run_id": self.run_id, "evidence_number": "1"})
        self.assertEqual(linked.status_code, 201, linked.text)

    def test_a_case_with_work_in_progress_is_not_removed(self) -> None:
        with mock.patch.object(self.store.get(self.run_id), "status", "running"):
            self.assertEqual(self.client.delete(f"/api/cases/{self.case_id}").status_code, 409)
        with mock.patch("rapidtriage.api.app.case_workspace.CaseWorkspace.hash_running", return_value=True):
            self.assertEqual(self.client.delete(f"/api/cases/{self.case_id}").status_code, 409)
        self.assertEqual(self.client.get(f"/api/cases/{self.case_id}").status_code, 200)


if __name__ == "__main__":
    unittest.main()
