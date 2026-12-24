"""SQLite reserves names that start with ``sqlite_``; an app table such as ``sqlitebackup`` is evidence."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.api.app.sqlite.database import (
    first_sqlite_table_name,
    list_sqlite_tables,
)
from rapidtriage.artifacts._shared import sqlite_table_names
from rapidtriage.core.source_reader import sqlite_tables


class SqliteNamedTableTests(unittest.TestCase):
    def test_only_reserved_names_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "app.db"
            with closing(sqlite3.connect(path)) as connection:
                connection.row_factory = sqlite3.Row
                connection.execute("CREATE TABLE sqlitebackup (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT)")
                connection.execute("INSERT INTO sqlitebackup (body) VALUES ('synthetic')")
                connection.commit()
                self.assertEqual(
                    connection.execute("SELECT count(*) FROM sqlite_master WHERE name = 'sqlite_sequence'").fetchone()[0], 1
                )
                for reader in (list_sqlite_tables, sqlite_table_names, sqlite_tables.list_sqlite_tables):
                    with self.subTest(reader.__module__):
                        self.assertEqual(reader(connection), ["sqlitebackup"])
            self.assertEqual(first_sqlite_table_name(path), "sqlitebackup")


if __name__ == "__main__":
    unittest.main()
