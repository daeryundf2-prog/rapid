"""SQLite databases whose deleted rows stay in the file."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def open_database(path: Path, page_size: int = 4096, encoding: str = "UTF-8") -> sqlite3.Connection:
    connection = sqlite3.connect(path, isolation_level=None)
    connection.execute(f"PRAGMA page_size = {page_size}")
    connection.execute(f"PRAGMA encoding = '{encoding}'")
    # WHY: Debian/Ubuntu builds SQLite with secure_delete on, which zeroes freed evidence bytes; browsers do not.
    connection.execute("PRAGMA secure_delete = OFF")
    return connection


def build_history_db(path: Path) -> None:
    connection = open_database(path)
    connection.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    connection.execute("BEGIN")
    for index in range(1000):
        connection.execute("INSERT INTO urls (url, title) VALUES (?, ?)", (f"https://example.test/synthetic-page-{index}", f"Synthetic Title {index}"))
    connection.execute("COMMIT")
    connection.execute("DELETE FROM urls WHERE id > 5")
    connection.close()
