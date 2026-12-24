"""A case DB whose last write was cut short by a power failure or an ended process."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.base import CaseDatabaseError
from rapidtriage.core.sqlite_files import sidecar


class InterruptedWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def interrupted(self) -> Path:
        """The files as they are on disk in the middle of a transaction that has reached the database file."""
        source, left = self.folder / "writing.db", self.folder / "case.db"
        CaseDatabase(source, bulk_load=True).initialize()
        with closing(sqlite3.connect(source)) as writer:
            writer.execute("PRAGMA journal_mode = DELETE")
            writer.execute("PRAGMA cache_size = 5")
            writer.execute("CREATE TABLE lost(value)")
            writer.commit()
            writer.execute("BEGIN IMMEDIATE")
            writer.executemany("INSERT INTO lost VALUES (?)", (("x" * 500,) for _ in range(2000)))
            shutil.copyfile(source, left)
            shutil.copyfile(sidecar(source, "-journal"), sidecar(left, "-journal"))
            writer.rollback()
        return left

    def test_the_next_run_undoes_it_and_writes_the_case_db(self) -> None:
        path = self.interrupted()
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as reader:
            self.assertRaisesRegex(sqlite3.OperationalError, "readonly", reader.execute, "SELECT count(*) FROM lost")
        with CaseDatabase(path).atomic_run_import() as (_importer, connection):
            self.assertEqual(connection.execute("SELECT count(*) FROM lost").fetchone()[0], 0)
        self.assertFalse(sidecar(path, "-journal").exists())

    def test_an_evidence_database_is_refused_unchanged(self) -> None:
        source, evidence = self.folder / "browser.db", self.folder / "History"
        with closing(sqlite3.connect(source)) as writer:
            writer.execute("CREATE TABLE urls(value)")
            writer.commit()
            writer.execute("PRAGMA cache_size = 5")
            writer.execute("BEGIN IMMEDIATE")
            writer.executemany("INSERT INTO urls VALUES (?)", (("x" * 500,) for _ in range(2000)))
            shutil.copyfile(source, evidence)
            shutil.copyfile(sidecar(source, "-journal"), sidecar(evidence, "-journal"))
            writer.rollback()
        before = evidence.read_bytes(), sidecar(evidence, "-journal").read_bytes()
        with self.assertRaises(CaseDatabaseError):
            CaseDatabase(evidence).initialize()
        self.assertEqual(before, (evidence.read_bytes(), sidecar(evidence, "-journal").read_bytes()))

    def test_a_file_that_is_no_database_is_still_refused(self) -> None:
        path = self.folder / "case.db"
        path.write_bytes(b"not a database" * 100)
        sidecar(path, "-journal").write_bytes(b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" + bytes(600))
        with self.assertRaises(CaseDatabaseError):
            CaseDatabase(path).initialize()


if __name__ == "__main__":
    unittest.main()
