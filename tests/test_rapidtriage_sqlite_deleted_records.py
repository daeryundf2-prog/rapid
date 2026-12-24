from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.browser import collect_sqlite_deleted_record_rows
from rapidtriage.core.sqlite_wal import sqlite_freelist_deleted_table_rows


def build_synthetic_history_db(db_path: Path) -> None:
    # WHY: delete-without-VACUUM leaves pre-DELETE bytes on the freed page as recoverable evidence.
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute("PRAGMA page_size = 4096")
        # WHY: Debian/Ubuntu builds SQLite with secure_delete on, which zeroes freed evidence bytes; browsers do not.
        connection.execute("PRAGMA secure_delete = OFF")
        connection.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
        for index in range(200):
            connection.execute(
                "INSERT INTO urls (url, title) VALUES (?, ?)",
                (f"https://example.test/synthetic-page-{index}", f"Synthetic Title {index}"),
            )
        connection.commit()
        connection.execute("DELETE FROM urls WHERE id > 5")
        connection.commit()
    finally:
        connection.close()


class SqliteFreelistDeletedRecordTests(unittest.TestCase):
    def test_freelist_scan_recovers_deleted_url_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "History"
            build_synthetic_history_db(db_path)

            candidates = sqlite_freelist_deleted_table_rows(db_path)

        self.assertTrue(candidates, "expected at least one recovered freelist row candidate")
        for candidate in candidates:
            self.assertIn("byte_offset", candidate)
            self.assertIn("page_number", candidate)
            self.assertIn("table_guess", candidate)
            self.assertIn("values_preview", candidate)

    def test_collect_sqlite_deleted_record_rows_emits_artifact_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "History"
            build_synthetic_history_db(db_path)

            rows = list(collect_sqlite_deleted_record_rows(provider="windows-browser", source_path=db_path))

        self.assertEqual([row.details["row_limit"] for row in rows if row.artifact_type == "collection-error"], [20])
        rows = [row for row in rows if row.artifact_type != "collection-error"]
        self.assertEqual(len(rows), 20)
        for row in rows:
            self.assertEqual(row.artifact_type, "sqlite-deleted-record")
            self.assertEqual(row.details["source_db"], str(db_path.resolve()))
            self.assertTrue(row.details["validation_required"])

    def test_db_without_deleted_rows_yields_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "History"
            connection = sqlite3.connect(str(db_path))
            connection.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)")
            connection.execute("INSERT INTO urls (url) VALUES ('https://example.test/only-row')")
            connection.commit()
            connection.close()

            candidates = sqlite_freelist_deleted_table_rows(db_path)

        self.assertEqual(candidates, [])


if __name__ == "__main__":
    unittest.main()
