"""Participant lists and cloud sync databases (synthetic inputs only)."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.mobile import helpers
from rapidtriage.artifacts.windows.browser import cloud_sync


class MobileHelperTests(unittest.TestCase):
    def test_participant_names_with_commas_stay_whole(self) -> None:
        self.assertEqual(helpers.split_participants("Kim, Minsu; Lee, Young"), (["Kim, Minsu", "Lee, Young"], True))
        self.assertEqual(helpers.split_participants("a,b"), (["a", "b"], False))


class CloudSyncTests(unittest.TestCase):
    def collect(self, relative: str, rows: int = 3) -> list:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("CREATE TABLE files (local_path TEXT, sync_status TEXT)")
            connection.executemany("INSERT INTO files VALUES (?, 'synced')", [(f"C:\\{index}.txt",) for index in range(rows)])
            connection.commit()
        return list(cloud_sync.collect_desktop_cloud_sync_db_artifacts(self.root))

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        # WHY: the examiner keeps the evidence copy in a synced folder; that says nothing about the evidence.
        self.root = Path(folder.name) / "OneDrive" / "case"

    def test_examiner_folder_does_not_make_a_sync_database(self) -> None:
        self.assertEqual(self.collect("Users/kim/notes.db"), [])


if __name__ == "__main__":
    unittest.main()
