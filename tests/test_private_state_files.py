"""The run list, its logs and the workspace case DB are readable by the server's account only (POSIX)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.case_workspace import CaseWorkspace
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.sqlite_files import copy_database


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@unittest.skipIf(os.name == "nt", "Windows files keep the access list of their folder")
class PrivateStateFileTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.umask, os.umask(0o022))
        self.base = Path(temp.name)
        self.state = self.base / "state" / "runs.json"
        run_dir = self.base / "run"
        run_dir.mkdir()
        summary = run_dir / "rapidtriage-run-summary.json"
        summary.write_text(json.dumps({"mode": "fraud", "outputs": {}}), encoding="utf-8")
        self.store = RunJobStore(state_path=self.state)
        self.run_id = self.store.import_completed_run(run_dir).run_id

    def test_new_files_are_owner_only(self) -> None:
        self.store.remove(self.run_id, actor="kim")
        workspace = CaseWorkspace(self.store)
        workspace.intake.create_case(case_id="case-1", fields={"case_number": "1"}, case_root="", actor="kim")
        found = {path.name: mode(path) for path in self.state.parent.iterdir()}
        self.assertLessEqual({"runs.json", "runs-removed.jsonl", "rapidtriage-cases.db"}, set(found))
        self.assertEqual(set(found.values()), {0o600}, found)

    def test_files_of_an_earlier_version_are_narrowed_when_opened(self) -> None:
        workspace = CaseWorkspace(self.store)
        workspace.intake.create_case(case_id="case-1", fields={"case_number": "1"}, case_root="", actor="kim")
        self.store.remove(self.run_id, actor="kim")
        database = workspace.path()
        backup = database.with_name(f"{database.name}.schema-v1-20260101T000000Z.bak")
        shutil.copy(database, backup)
        files = [self.state, self.state.with_name("runs-removed.jsonl"), database, backup]
        for path in files:
            path.chmod(0o644)
        reopened = CaseWorkspace(RunJobStore(state_path=self.state))
        self.assertEqual([case["case_id"] for case in reopened.intake.list_cases()], ["case-1"])
        self.assertEqual({path.name: mode(path) for path in files}, {path.name: 0o600 for path in files})

    def test_a_database_copy_is_no_more_readable_than_its_source(self) -> None:
        workspace = CaseWorkspace(self.store)
        workspace.intake.list_cases()
        copy_database(workspace.path(), self.base / "copy.db")
        self.assertEqual(mode(self.base / "copy.db"), 0o600)


if __name__ == "__main__":
    unittest.main()
