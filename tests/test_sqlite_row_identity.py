"""Row numbers of tables with an INTEGER PRIMARY KEY. SQLite "ROWIDs and the INTEGER PRIMARY KEY"
(https://www.sqlite.org/lang_createtable.html#rowid): the column is an alias of the rowid, and a query that
selects ``rowid`` without ``AS`` returns it under the column's own name."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.generic import desktop_ai, local_llm, sticky_notes
from rapidtriage.artifacts.windows.system.bits import bits_qmgr_sqlite_profile
from rapidtriage.core.sqlite_snapshot import DatabaseCopy


def read_database(name: str, statements: tuple[str, ...], reader: Callable[[Path], object]) -> object:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        with closing(sqlite3.connect(path)) as connection, connection:
            for statement in statements:
                connection.execute(statement)
        return reader(path)


MESSAGES = (
    "CREATE TABLE messages (id INTEGER PRIMARY KEY, role TEXT, content TEXT)",
    "INSERT INTO messages VALUES (7, 'user', 'hello'), (9, 'assistant', 'hi')",
)


class IntegerPrimaryKeyTests(unittest.TestCase):
    def test_local_llm_messages(self) -> None:
        def read(path: Path) -> list:
            rows = local_llm.collect_local_llm_prompt_candidates(path=path, product="", source_hashes={})
            return [(row.details["rowid"], row.details["content_preview"]) for row in rows]

        self.assertEqual(read_database("chat.db", MESSAGES, read), [(7, "hello"), (9, "hi")])

    def test_desktop_ai_messages(self) -> None:
        profile = {"message_table_candidates": [{"name": "messages", "columns": ["id", "role", "content"]}]}

        def read(path: Path) -> list:
            rows = desktop_ai.collect_desktop_ai_conversation_candidates(path=path, product="", sqlite_profile=profile)
            return [(row.details["rowid"], row.details["content_preview"]) for row in rows]

        self.assertEqual(read_database("chat.db", MESSAGES, read), [(7, "hello"), (9, "hi")])

    def test_sticky_notes(self) -> None:
        statements = ("CREATE TABLE Note (Id INTEGER PRIMARY KEY, Text TEXT, CreatedAt INTEGER)", "INSERT INTO Note VALUES (7, 'hello note', 1)")

        def read(path: Path) -> list:
            return [row.details["rowid"] for row in sticky_notes.collect_sticky_notes_sqlite(path) if row.artifact_type == "sticky-note"]

        self.assertEqual(read_database("plum.sqlite", statements, read), [7])

    def test_bits_jobs(self) -> None:
        statements = (
            "CREATE TABLE Jobs (JobId INTEGER PRIMARY KEY, RemoteUrl TEXT)",
            "INSERT INTO Jobs VALUES (7, 'https://example.com/a.bin')",
        )
        profile, _ = read_database("qmgr.db", statements, lambda path: bits_qmgr_sqlite_profile(path, DatabaseCopy()))
        self.assertEqual((profile["open_status"], profile["row_candidate_count"]), ("opened", 1))
        row = profile["row_candidates"][0]
        self.assertEqual((row["rowid"], row["source_locator"]["rowid"], row["values"]["JobId"]), (7, 7, "7"))
        self.assertEqual(row["citation_text"], "SQLite table Jobs rowid 7")


if __name__ == "__main__":
    unittest.main()
