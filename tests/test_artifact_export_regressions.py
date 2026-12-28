"""Synthetic boundary cases for exported records and their source attribution."""

import sqlite3
import tempfile
import unittest
from pathlib import Path


class ExportRegressionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def database(self, path):
        connection = sqlite3.connect(path)
        self.addCleanup(connection.close)
        return connection

    def test_rerun_does_not_remove_unrelated_review_files(self):
        p = self.root / "example.db"
        self.database(p).execute("create table data(value)")
        output = self.root / "out"
        first = self.preview(p, output)
        directory = Path(first["safe_copy"]["copy_directory"])
        memo = directory / "review.txt"
        memo.write_text("keep")
        second = self.preview(p, output)
        self.assertNotEqual(str(directory), second["safe_copy"]["copy_directory"])
        self.assertEqual(memo.read_text(), "keep")

    def preview(self, p, output=None):
        from rapidtriage.core.sqlite_wal import build_sqlite_wal_preview

        return build_sqlite_wal_preview(
            database_path=p, output_dir=output, tool_resolver=lambda _: None
        )

    def test_preview_rerun_ignores_old_exports(self):

        import subprocess

        p = self.root / "notes.db"
        with self.database(p) as db:
            db.execute("create table note(body)")
        output = self.root / "review"
        self.preview(p, output)
        old = output / "trusted-tool-output" / "old.csv"
        old.write_text("rowid,name\n1,Tea\n")
        from rapidtriage.core.sqlite_wal import build_sqlite_wal_preview

        r = build_sqlite_wal_preview(
            database_path=p,
            output_dir=output,
            tool_resolver=lambda _: "stub",
            command_runner=lambda cmd, **kw: subprocess.CompletedProcess(
                cmd, 0, "", ""
            ),
        )
        self.assertTrue(old.exists())
        self.assertEqual(r["trusted_tool_profile"]["exports"], [])
        self.assertFalse(
            r["trusted_tool_profile"]["summary"]["ready_for_candidate_diff"]
        )
