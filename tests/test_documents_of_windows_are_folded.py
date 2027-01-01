from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "token-1234567890"
USER = ("Users/kim/Documents/계약.txt", "Users/kim/AppData/Local/Vendor/log.txt", "업무/메모.txt", "Windows/Temp/dump.txt", "ProgramData/loose.txt", "Windows 백업/a.txt")
SOFTWARE = ("Windows/System32/license.txt", "Program Files (x86)/Tool/readme.txt", "ProgramData/Tool/readme.txt", "MSOCache/All Users/x/eula.txt")


class DocumentGroupTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        evidence, output = Path(folder.name) / "evidence", Path(folder.name) / "out"
        for name in (*USER, *SOFTWARE):
            (evidence / name).parent.mkdir(parents=True, exist_ok=True)
            (evidence / name).write_text("invoice" if "readme" in name or "계약" in name else "글", encoding="utf-8")
        run_triage_mode(evidence, mode="fraud", output_dir=output)
        self.stored = json.loads((output / "rapidtriage-docs.json").read_text(encoding="utf-8"))
        self.root = str(evidence)
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        self.client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}, base_url="http://127.0.0.1:8000")
        self.addCleanup(self.client.close)
        self.run = self.client.post("/api/runs/import", json={"output_dir": str(output)}).json()["run_id"]

    def page(self, rows: str = "candidates", **params: object) -> tuple[list[str], dict[str, object]]:
        body = self.client.get(f"/api/runs/{self.run}/docs", params=params).json()
        return [str(Path(row["path"]).relative_to(Path(self.root).resolve()).as_posix()) for row in body[rows]], body

    def test_the_documents_of_windows_and_programs_are_left_out_and_counted(self) -> None:
        names, body = self.page(all=1, order="documents-first", software=0)
        self.assertEqual((sorted(names), body["software_count"], body["matched"]), (sorted(USER), len(SOFTWARE), len(USER)))
        for name, row in zip(names, body["candidates"], strict=True):
            self.assertTrue(self.stored["candidates"][row["record_index"]]["path"].replace("\\", "/").endswith(name))

    def test_the_whole_list_has_them_last(self) -> None:
        names, body = self.page(all=1, order="documents-first")
        self.assertEqual((sorted(names[: len(USER)]), sorted(names[len(USER) :])), (sorted(USER), sorted(SOFTWARE)))
        self.assertNotIn("software_count", body)

    def test_pages_and_other_conditions_count_both_groups(self) -> None:
        first, _body = self.page(all=1, order="documents-first", software=0, limit=4)
        second, _body = self.page(all=1, order="documents-first", software=0, limit=4, offset=4)
        self.assertEqual(sorted(first + second), sorted(USER))
        names, body = self.page(all=1, software=0, q="readme")
        self.assertEqual((names, body["software_count"]), ([], 2))
        names, body = self.page("results", software=0)
        self.assertEqual((names, body["software_count"]), ([USER[0]], 2))


if __name__ == "__main__":
    unittest.main()
