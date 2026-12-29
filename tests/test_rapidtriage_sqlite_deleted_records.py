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

            notes: list[str] = []
            rows = list(collect_sqlite_deleted_record_rows(provider="windows-browser", source_path=db_path, notes=notes))

        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(row.artifact_type, "sqlite-deleted-record")
            self.assertEqual(row.details["source_db"], str(db_path.resolve()))
            self.assertTrue(row.details["validation_required"])
        # WHY: 195 deleted rows do not fit the row limit: every evidence row and the collection notes say what was left.
        self.assertEqual(rows[0].details["recovery_limits"]["max_rows"], len(rows))
        self.assertEqual(len(notes), 1)
        self.assertIn(f"{len(rows)}행을 꺼냈고", notes[0])

    def test_what_the_reading_limits_leave_out_is_counted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "History"
            build_synthetic_history_db(db_path)
            capped: dict[str, int] = {}
            rows = sqlite_freelist_deleted_table_rows(db_path, limits=capped)
            uncapped: dict[str, int] = {}
            every = sqlite_freelist_deleted_table_rows(db_path, max_rows=10**6, limits=uncapped)
            small = Path(tmp) / "small"
            connection = sqlite3.connect(str(small))
            connection.execute("PRAGMA secure_delete = OFF")
            connection.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)")
            connection.executemany("INSERT INTO urls (url) VALUES (?)", [("x" * 1500,) for _ in range(6)])
            connection.commit()
            connection.execute("DELETE FROM urls WHERE id > 1")
            connection.commit()
            connection.close()
            whole: dict[str, int] = {}
            small_rows = sqlite_freelist_deleted_table_rows(small, limits=whole)

        self.assertEqual((len(rows), capped["max_rows"]), (20, 20))
        self.assertGreater(capped["freelist_pages_not_examined"] + capped["cells_not_read"], 0)
        self.assertGreater(len(every), len(rows))
        self.assertNotIn("max_rows", uncapped)
        self.assertNotIn("freelist_pages_not_examined", uncapped)
        self.assertTrue(small_rows)
        self.assertEqual(whole, {})

    def test_a_damaged_freelist_count_is_damage_not_a_reading_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "History"
            connection = sqlite3.connect(str(db_path))
            connection.execute("PRAGMA secure_delete = OFF")
            connection.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)")
            connection.executemany("INSERT INTO urls (url) VALUES (?)", [("x" * 1500,) for _ in range(6)])
            connection.commit()
            connection.execute("DELETE FROM urls WHERE id > 1")
            connection.commit()
            connection.close()
            data = bytearray(db_path.read_bytes())
            # WHY: SQLite file format, header offset 36: the total number of freelist pages, here 50 more than the chain holds.
            data[36:40] = (int.from_bytes(data[36:40], "big") + 50).to_bytes(4, "big")
            db_path.write_bytes(bytes(data))
            limits: dict[str, int] = {}
            damage: dict[str, object] = {}
            candidates = sqlite_freelist_deleted_table_rows(db_path, limits=limits, damage=damage)
            notes: list[str] = []
            rows = list(collect_sqlite_deleted_record_rows(provider="windows-browser", source_path=db_path, notes=notes))

        self.assertTrue(candidates)
        self.assertEqual(limits, {})
        self.assertEqual(damage, {"freelist_pages_unreachable": 50, "freelist_anomalies": ["freelist-page-count-exceeds-chain"]})
        self.assertEqual(rows[0].details["freelist_damage"], damage)
        self.assertNotIn("recovery_limits", rows[0].details)
        self.assertEqual(len(notes), 1)
        self.assertNotIn("읽기 상한에서 멈췄습니다", notes[0])
        self.assertIn("50쪽에 닿지 못했습니다", notes[0])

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
