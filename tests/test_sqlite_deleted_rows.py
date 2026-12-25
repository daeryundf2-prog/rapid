"""Rows deleted from SQLite databases: every one given existed with exactly these values, and none that still exists is given."""

from __future__ import annotations

import json
import random
import sqlite3
import struct
import tempfile
import time
import tracemalloc
import unittest
from collections import Counter, defaultdict
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.sqlite import build_sqlite_deleted_rows
from rapidtriage.artifacts import collect_rows
from rapidtriage.artifacts.deleted_db_rows import DeletedDatabaseRowsProvider
from rapidtriage.artifacts.secret_values import looks_secret, shown_row_values
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from rapidtriage.core.sqlite_wal import (
    DeletedRow,
    DeletedRows,
    deleted_rows,
    read_deleted_rows,
)
from tests.sqlite_deleted_support import build_history_db, open_database

CLOUD_ENTRY = (
    "CREATE TABLE cloud_entry (doc_id TEXT, filename TEXT, modified INTEGER, created INTEGER, acl_role INTEGER, doc_type INTEGER, "
    "removed INTEGER, size INTEGER, checksum TEXT, shared INTEGER, resource_type TEXT, PRIMARY KEY (doc_id))"
)
TABLES = {
    "cloud_entry": CLOUD_ENTRY,
    "urls": "CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR, visits INTEGER NOT NULL, at INTEGER NOT NULL)",
    "relations": "CREATE TABLE relations(child TEXT, parent TEXT, UNIQUE(child, parent))",
    "message": "CREATE TABLE message(_id INTEGER PRIMARY KEY, body TEXT, data BLOB, score REAL, at DATETIME, flag BOOLEAN)",
    "small": "CREATE TABLE small(id INTEGER PRIMARY KEY, n INTEGER)",
    "untyped": "CREATE TABLE untyped(a, b, c)",
}
LETTERS = "가나다라마바사 abcdefgh한글test-0123456789/:."


def typed(value: object) -> tuple[str, object]:
    return type(value).__name__, value


class History:
    """A database changed at random, and every version each of its rows ever had."""

    def __init__(self, path: Path, seed: int, *, changes: bool) -> None:
        self.random = random.Random(seed)
        self.versions: dict[str, dict[int, set[tuple[object, ...]]]] = defaultdict(lambda: defaultdict(set))
        self.deleted: set[tuple[str, int]] = set()
        pick = self.random
        self.connection = open_database(path, pick.choice((512, 1024, 4096)), pick.choice(("UTF-8", "UTF-8", "UTF-16le")))
        self.names = pick.sample(sorted(TABLES), pick.randint(1, len(TABLES)))
        for name in self.names:
            self.connection.execute(TABLES[name])
        if "urls" in self.names:
            self.connection.execute("CREATE INDEX by_time ON urls(visits, at)")
        count = pick.choice((5, 40, 150))
        self.connection.execute("BEGIN")
        for _ in range(count):
            self.insert(pick.choice(self.names))
        self.connection.execute("COMMIT")
        for _ in range(count):
            name = pick.choice(self.names)
            alive = sorted(rowid for rowid in self.versions[name] if (name, rowid) not in self.deleted)
            if changes and pick.random() < 0.4:
                self.insert(name)
            elif changes and alive and pick.random() < 0.4:
                self.update(name, pick.choice(alive))
            elif alive:
                self.delete(name, pick.choice(alive))
        self.present = {
            name: {row[0]: tuple(map(typed, row[1:])) for row in self.connection.execute(f"SELECT rowid, * FROM {name}")} for name in self.names
        }
        self.connection.close()

    def text(self, low: int, high: int) -> str:
        return "".join(self.random.choice(LETTERS) for _ in range(self.random.randint(low, high)))

    def number(self) -> int | None:
        return self.random.choice((None, 0, 1, 2, -1, 127, 128, -129, 32768, self.random.getrandbits(31), -self.random.getrandbits(62)))

    def values(self, name: str) -> tuple[object, ...]:
        pick = self.random
        if name == "cloud_entry":
            return (self.text(28, 28), self.text(3, 40), pick.getrandbits(31), pick.getrandbits(31), 0, 1, 0, self.number(), self.text(32, 32), 1, "file")
        if name == "urls":
            return None, "https://" + self.text(5, 200), self.text(0, 60), pick.randint(0, 300), 13_000_000_000_000_000 + pick.getrandbits(40)
        if name == "relations":
            return self.text(5, 30), self.text(4, 30)
        if name == "message":
            data = pick.choice((None, pick.randbytes(pick.randint(0, 80))))
            return None, self.text(0, pick.choice((30, 30, 3000))), data, pick.choice((None, 1.5, 3.0, pick.random())), "2015-03-24 10:00:00", 1
        if name == "small":
            return None, self.number()
        return tuple(pick.choice((None, self.number(), pick.random(), self.text(1, 60), pick.randbytes(5))) for _ in range(3))

    def remember(self, name: str, rowid: int) -> None:
        self.versions[name][rowid].add(tuple(map(typed, self.connection.execute(f"SELECT * FROM {name} WHERE rowid = ?", (rowid,)).fetchone())))
        self.deleted.discard((name, rowid))

    def insert(self, name: str) -> None:
        values = self.values(name)
        cursor = self.connection.execute(f"INSERT OR IGNORE INTO {name} VALUES({','.join('?' * len(values))})", values)
        if cursor.rowcount:
            self.remember(name, cursor.lastrowid)

    def update(self, name: str, rowid: int) -> None:
        column = self.connection.execute(f"PRAGMA table_info({name})").fetchall()[-1][1]
        self.connection.execute(f"UPDATE OR IGNORE {name} SET {column} = ? WHERE rowid = ?", (self.values(name)[-1], rowid))
        self.remember(name, rowid)

    def delete(self, name: str, rowid: int) -> None:
        self.connection.execute(f"DELETE FROM {name} WHERE rowid = ?", (rowid,))
        self.deleted.add((name, rowid))

    def matches(self, row: object) -> set[tuple[str, int]]:
        """The rows, now or before, that ``row`` can be."""
        found = set()
        known = [(index, typed(value)) for index, (name, value) in enumerate(row.values.items()) if name not in row.lost]  # type: ignore[attr-defined]
        for table in row.fitting_tables:  # type: ignore[attr-defined]
            for rowid, versions in self.versions[table].items():
                if row.rowid in (None, rowid) and any(all(version[index] == value or (value[1] is None and version[index][1] == rowid) for index, value in known) for version in versions):  # type: ignore[attr-defined]
                    found.add((table, rowid))
        return found


class DeletedRowTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()
        self.path = self.folder / "test.db"

    def read(self, **options: int) -> DeletedRows:
        found = read_deleted_rows(self.path, **options)
        self.assertEqual(found.status, "read", found.limits_ko)
        return found

    def test_every_row_given_was_once_stored_with_these_values(self) -> None:
        deleted = given = 0
        for changes in (False, True):
            for seed in range(25):
                self.path = self.folder / f"{changes}-{seed}.db"
                history = History(self.path, seed, changes=changes)
                rows = self.read().rows
                for row in rows:
                    with self.subTest(changes=changes, seed=seed, row=row):
                        self.assertTrue(history.matches(row))
                        if row.rowid is not None and row.table and not row.lost:
                            self.assertNotEqual(tuple(map(typed, row.values.values())), history.present[row.table].get(row.rowid))
                if not changes:
                    deleted += len(history.deleted)
                    given += len(set().union(*(history.matches(row) for row in rows)) & history.deleted)
        self.assertGreater(given, deleted * 0.35)

    def test_a_deleted_row_that_lost_its_start_is_partial(self) -> None:
        """The two deleted files of the sync database of the NIST Data Leakage case: the row number of one is overwritten."""
        first = ("0Bz0ye6gXtiZaakx6d3R3c0JmM1U", "happy_holiday.jpg", 1422563714, 1427142762, 0, 1, 0, 440517, "0c77d6a2704155dbfdf29817769b7478", 1, "file")
        second = ("0Bz0ye6gXtiZaVl8yVU5mWHlGbWc", "do_u_wanna_build_a_snow_man.mp3", 1422636560, 1427142765, 0, 1, 0, 6844294, "2c4553f99533d85adb104b3a5c38521a", 1, "file")
        connection = open_database(self.path, 1024)
        connection.execute(CLOUD_ENTRY)
        for row in (("root", "root", None, None, None, 0, 0, None, None, 0, None), first, second):
            connection.execute(f"INSERT INTO cloud_entry VALUES({','.join('?' * 11)})", row)
        connection.execute("DELETE FROM cloud_entry WHERE filename = ?", (first[1],))
        connection.execute("DELETE FROM cloud_entry WHERE filename = ?", (second[1],))
        connection.close()
        whole, partial = self.read().rows
        self.assertEqual((whole.rowid, tuple(whole.values.values()), whole.lost), (3, second, ()))
        self.assertEqual((partial.rowid, tuple(partial.values.values()), partial.lost, partial.state), (None, first, ("rowid",), "deleted"))
        self.assertTrue(partial.partial)

    def test_an_earlier_version_and_a_moved_copy_are_told_apart(self) -> None:
        for number, body, state, moved in ((5, "note number X", "older-version", None), (9, "note number 5", "deleted", 9)):
            with self.subTest(number=number):
                self.path = self.folder / f"{number}.db"
                connection = open_database(self.path)
                connection.execute("CREATE TABLE note(id INTEGER PRIMARY KEY, body TEXT)")
                connection.executemany("INSERT INTO note VALUES(?, ?)", [(i, f"note number {i}") for i in range(1, 6)])
                connection.execute("DELETE FROM note WHERE id = 5")
                connection.execute("DELETE FROM note WHERE id = 4")
                connection.execute("INSERT INTO note VALUES(?, ?)", (number, body))
                connection.close()
                [row] = [row for row in self.read().rows if row.rowid == 5]
                self.assertEqual((row.values["body"], row.state, row.same_content_rowid), ("note number 5", state, moved))

    def test_a_changed_row_without_its_number_is_not_called_deleted(self) -> None:
        connection = open_database(self.path)
        connection.execute("CREATE TABLE note(id INTEGER PRIMARY KEY, body TEXT)")
        connection.executemany("INSERT INTO note VALUES(?, ?)", [(i, f"note number {i}") for i in range(1, 6)])
        connection.execute("UPDATE note SET body = 'a much longer text than the first one' WHERE id = 2")
        connection.close()
        [row] = self.read().rows
        self.assertEqual((row.values["body"], row.rowid, row.state), ("note number 2", None, "deleted-or-changed"))

    def test_a_row_in_the_write_ahead_log_is_present(self) -> None:
        connection = open_database(self.path)
        connection.execute("CREATE TABLE note(id INTEGER PRIMARY KEY, body TEXT)")
        connection.executemany("INSERT INTO note VALUES(?, ?)", [(i, f"note number {i}") for i in range(1, 6)])
        connection.execute("DELETE FROM note WHERE id = 5")
        self.assertEqual([row.rowid for row in self.read().rows], [5])
        if connection.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
            self.skipTest("no WAL support on this file system")
        connection.execute("INSERT INTO note VALUES(5, 'note number 5')")
        self.assertEqual(self.read().rows, [])
        connection.close()

    def test_rows_on_free_pages_and_a_cut_value(self) -> None:
        connection = open_database(self.path)
        connection.execute("CREATE TABLE history(id INTEGER PRIMARY KEY, url TEXT, body TEXT)")
        connection.execute("BEGIN")
        connection.executemany("INSERT INTO history VALUES(?, ?, ?)", [(i, f"https://example.test/{i}", "z" * (i % 3 * 5000)) for i in range(1, 400)])
        connection.execute("COMMIT")
        connection.execute("DELETE FROM history")
        connection.close()
        rows = [row for row in self.read().rows if row.rowid is not None]
        self.assertGreater(len(rows), 200)
        for row in rows:
            url, body = list(row.values)[1:]
            self.assertEqual(row.values[url], f"https://example.test/{row.rowid}")
            self.assertEqual(row.lost, (body,) if row.rowid % 3 else ())
        limited = self.read(max_rows=7)
        self.assertEqual(len(limited.rows), 7)
        self.assertTrue(limited.limits_ko)

    def test_a_damaged_freelist_is_said(self) -> None:
        build_history_db(self.path)
        data = bytearray(self.path.read_bytes())
        trunk = (int.from_bytes(data[32:36], "big") - 1) * 4096
        for position, value in ((trunk, trunk // 4096 + 1), (trunk, 0xFFFFFF), (trunk + 4, 4096)):
            with self.subTest(position=position - trunk, value=value):
                damaged = bytearray(data)
                struct.pack_into(">I", damaged, position, value)
                self.path.write_bytes(damaged)
                found = self.read()
                self.assertTrue(any("손상" in limit for limit in found.limits_ko))
                for row in found.rows:
                    url, title = list(row.values.values())[1:]
                    self.assertEqual(str(url).rpartition("-")[2], str(title).rpartition(" ")[2])

    def test_the_file_is_not_held_in_memory(self) -> None:
        build_history_db(self.path)
        with self.path.open("r+b") as handle:
            handle.truncate(self.path.stat().st_size + (24 << 20))
        tracemalloc.start()
        try:
            self.assertTrue(self.read().rows)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 4 << 20)

    def test_other_files_give_a_status(self) -> None:
        self.path.write_bytes(b"not a database at all")
        self.assertEqual(read_deleted_rows(self.path).status, "not-sqlite")
        self.path.write_bytes(b"SQLite format 3\x00" + bytes([16, 0, 1, 1, 0, 64, 32, 32]) + bytes(4072))
        self.assertIn(read_deleted_rows(self.path).status, ("not-sqlite", "unreadable", "damaged"))


MESSAGES = "(id INTEGER PRIMARY KEY, sender TEXT, receiver TEXT, sent_at INTEGER, read_at INTEGER, body TEXT)"


class UncertainTableTests(unittest.TestCase):
    """A page may have been of another table before; then the row is not said to be of the present one."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name).resolve() / "main.db"
        self.connection = open_database(self.path, 1024)
        self.addCleanup(self.connection.close)

    def fill(self, table: str, tag: str, count: int = 300) -> None:
        rows = [(i, f"{tag}-from-{i}", f"{tag}-to-{i}", 1_400_000_000 + i, 1_500_000_000 + i, f"{tag} text {i}") for i in range(1, count + 1)]
        self.connection.execute("BEGIN")
        self.connection.executemany(f"INSERT INTO {table} VALUES(?, ?, ?, ?, ?, ?)", rows)
        self.connection.execute("COMMIT")

    def assert_unnamed(self, rows: list[DeletedRow]) -> None:
        for row in rows:
            self.assertEqual((row.table, row.state), ("", "unknown-origin"))
            self.assertEqual(list(row.values), [f"{i}번째 값" for i in range(1, len(row.values) + 1)])

    def test_a_rebuilt_table_gives_no_deleted_messages(self) -> None:
        """An update of the program copies the rows to a table with its columns in another order and drops the old one."""
        self.connection.execute("CREATE TABLE messages(id INTEGER PRIMARY KEY, receiver TEXT, sender TEXT, read_at INTEGER, sent_at INTEGER, body TEXT)")
        self.fill("messages", "a")
        self.connection.execute(f"CREATE TABLE rebuilt{MESSAGES}")
        self.connection.execute("INSERT INTO rebuilt SELECT id, sender, receiver, sent_at, read_at, body FROM messages")
        self.connection.execute("DROP TABLE messages")
        self.connection.execute("ALTER TABLE rebuilt RENAME TO messages")
        found = read_deleted_rows(self.path)
        self.assertEqual(found.rows, [])
        self.assertGreater(found.still_present, 100)

    def test_rows_of_a_dropped_table_are_not_given_to_a_table_like_it(self) -> None:
        self.connection.execute(f"CREATE TABLE messages{MESSAGES}")
        self.connection.execute(f"CREATE TABLE drafts{MESSAGES}")
        self.fill("messages", "sent", 50)
        self.fill("drafts", "draft")
        self.connection.execute("DROP TABLE drafts")
        on_free_pages = read_deleted_rows(self.path).rows
        self.assertGreater(len(on_free_pages), 100)
        self.assertEqual({tuple(row.facts()["columns_if_table"]) for row in on_free_pages}, {()})  # type: ignore[arg-type]
        self.assert_unnamed(on_free_pages)
        # WHY: format: the table takes over the pages, and some of the old rows stay in what it does not use of them.
        self.connection.execute("BEGIN")
        for number in range(1_000, 1_200):
            self.connection.execute("INSERT INTO messages VALUES(?, 'x', 'y', 1, 2, 'z')", (number,))
        self.connection.execute("DELETE FROM messages WHERE id >= 1000 AND id % 9")
        self.connection.execute("COMMIT")
        self.assert_unnamed([row for row in read_deleted_rows(self.path).rows if "draft" in str(row.values)])

    def test_rows_that_fit_two_tables_name_neither(self) -> None:
        self.connection.execute(f"CREATE TABLE messages{MESSAGES}")
        self.connection.execute(f"CREATE TABLE archive{MESSAGES}")
        self.fill("messages", "sent", 40)
        self.fill("archive", "kept", 40)
        self.connection.execute("DELETE FROM messages WHERE id > 35")
        rows = read_deleted_rows(self.path).rows
        self.assertTrue(rows)
        self.assert_unnamed(rows)
        self.assertEqual(rows[0].fitting_tables, ("messages", "archive"))

    def test_minus_one_and_minus_two_are_two_values(self) -> None:
        self.connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, n INTEGER)")
        self.connection.executemany("INSERT INTO t VALUES(?, ?, ?)", [(i, f"same name {i % 2}", -2 if i <= 2 else -1) for i in range(1, 6)])
        self.connection.execute("DELETE FROM t WHERE id > 2")
        rows = read_deleted_rows(self.path).rows
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual((row.values["n"], row.same_content_rowid), (-1, None))

    def test_a_row_with_the_start_of_another_one_in_it_is_not_given(self) -> None:
        self.connection.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, at INTEGER, source INTEGER, kind INTEGER, segment INTEGER, spent INTEGER)")
        self.connection.executemany(
            "INSERT INTO visits VALUES(?, ?, ?, ?, ?, 0, ?)", [(i, 200 + i, 13_071_000_000_000_000 + i, 300 + i, 805_306_368, 70_000 + i) for i in range(1, 9)]
        )
        self.connection.execute("DELETE FROM visits WHERE id = 8")
        self.connection.close()
        [row] = read_deleted_rows(self.path).rows
        data = bytearray(self.path.read_bytes())
        body = data.index((13_071_000_000_000_008).to_bytes(8, "big"), row.offset)
        for part in (bytes([0x1A, 0x8D, 0x74, 8, 0, 2, 6, 2, 4, 8, 3]), bytes([0x1A, 0x8D, 0x74, 8, 0, 2, 6])):
            with self.subTest(part=part.hex()):
                end = row.offset + data[row.offset] + 2
                at = body if len(part) == 11 else end - len(part)
                self.path.write_bytes(data[:at] + part + data[at + len(part) :])
                found = read_deleted_rows(self.path)
                self.assertEqual(found.rows, [])
        self.path.write_bytes(data[: end - 1] + bytes([0x17]) + data[end:])
        [row] = read_deleted_rows(self.path).rows
        self.assertEqual((row.values["spent"], row.lost), (None, ("spent",)))

    def test_rows_only_the_log_deletes_are_said(self) -> None:
        self.connection.execute(f"CREATE TABLE messages{MESSAGES}")
        self.fill("messages", "sent", 150)
        if self.connection.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
            self.skipTest("no WAL support on this file system")
        self.connection.execute("PRAGMA wal_autocheckpoint = 0")
        self.connection.execute("DELETE FROM messages WHERE id <= 90")
        found = read_deleted_rows(self.path)
        self.assertTrue(any("WAL에만 적힌 삭제" in limit and " 90개" in limit for limit in found.limits_ko), found.limits_ko)

    def test_a_damaged_database_is_not_searched(self) -> None:
        self.connection.execute(f"CREATE TABLE messages{MESSAGES}")
        self.fill("messages", "sent", 100)
        self.connection.close()
        data = bytearray(self.path.read_bytes())
        data[3 * 1024 : 4 * 1024] = b"\xff" * 1024
        self.path.write_bytes(data)
        found = read_deleted_rows(self.path)
        self.assertEqual((found.status, found.rows), ("damaged", []))
        self.assertIn("손상", found.limits_ko[0])


class LimitTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name).resolve() / "big.db"

    def fill(self, page_size: int, rows: int, text: int) -> None:
        connection = open_database(self.path, page_size)
        connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT)")
        connection.execute("BEGIN")
        connection.executemany("INSERT INTO t VALUES(?, ?)", ((i, f"{i:06}" + "x" * text) for i in range(rows)))
        connection.execute("COMMIT")
        connection.execute("DELETE FROM t WHERE id % 5 = 0")
        connection.close()

    def test_the_memory_does_not_grow_with_the_database(self) -> None:
        self.fill(4096, 20_000, 200)
        with patch.object(deleted_rows, "MAX_FOUND_ROWS", 1_000):
            tracemalloc.start()
            try:
                found = read_deleted_rows(self.path, max_rows=100, seconds=300)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertEqual(len(found.rows), 100)
        self.assertTrue(any("멈췄습니다" in limit for limit in found.limits_ko))
        self.assertLess(peak, 12 << 20)

    def test_large_pages_of_small_rows_are_read_in_time(self) -> None:
        self.fill(65536, 60_000, 0)
        started = time.monotonic()
        self.assertTrue(read_deleted_rows(self.path, seconds=60).rows)
        self.assertLess(time.monotonic() - started, 45)

    def test_no_time_left_is_said(self) -> None:
        self.fill(4096, 3_000, 50)
        found = read_deleted_rows(self.path, seconds=0)
        self.assertEqual(found.rows, [])
        self.assertIn("시간 상한", found.limits_ko[0])


class SecretTests(unittest.TestCase):
    TABLES = (
        ("CREATE TABLE autofill(name VARCHAR, value VARCHAR, count INTEGER)", ("card", "4111 1111 1111 1111", 3)),
        ("CREATE TABLE moz_formhistory(id INTEGER PRIMARY KEY, fieldname TEXT, value TEXT)", (None, "address", "Seoul Gangnam 12")),
        ("CREATE TABLE webappsstore2(scope TEXT, key TEXT, value TEXT)", ("a.test", "note", "my private text")),
        ("CREATE TABLE ItemTable(key TEXT, value BLOB)", ("note", b"private")),
        ("CREATE TABLE kv(key TEXT, value TEXT, at INTEGER)", ("greeting", "a plain private text", 500)),
    )

    def shown(self, schema: str, row: tuple[object, ...], *, drop: bool) -> str:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "t.db"
            connection = open_database(path)
            connection.execute(schema)
            table = schema.split()[2].partition("(")[0]
            if drop:
                connection.execute("CREATE TABLE gone(x)")
                connection.execute("DROP TABLE gone")
            for _ in range(4):
                connection.execute(f"INSERT INTO {table} VALUES({','.join('?' * len(row))})", row)
            connection.execute(f"UPDATE {table} SET rowid = rowid + 10 WHERE rowid < 3") if row[0] is not None else None
            connection.execute(f"DELETE FROM {table}")
            connection.close()
            payload = build_sqlite_deleted_rows(path)
            self.assertTrue(payload["rows"], payload)
            return json.dumps(payload["rows"], ensure_ascii=False)

    def test_values_of_forms_and_settings_are_withheld(self) -> None:
        for schema, row in self.TABLES:
            for drop in (False, True):
                with self.subTest(schema=schema, drop=drop):
                    text = self.shown(schema, row, drop=drop)
                    secret = next(value for value in reversed(row) if isinstance(value, (str, bytes)))
                    self.assertNotIn(secret if isinstance(secret, str) else secret.hex(), text)
                    self.assertIn("[가림]", text)

    def test_an_unnamed_value_is_judged_by_its_form(self) -> None:
        for text in (
            "4111 1111 1111 1111", "5500005555555559", "ya29.a0AfH6SMBx-abc_DEF123", "eyJhbGciOi.eyJzdWIi.c2ln", "900101-1234567",
            "0123456789abcdef0123456789abcdef",
        ):
            self.assertTrue(looks_secret(text), text)
        for text in ("iPhone15", "kospi2024", "covid19", "lee135", "happy_holiday.jpg", "https://a.test/page1", "안녕하세요 내일 3시", "13071000000000000", "root"):
            self.assertFalse(looks_secret(text), text)

    def test_a_row_like_a_login_withholds_its_words(self) -> None:
        def shown(*values: object) -> list[object]:
            names = [f"{i}번째 값" for i in range(len(values))]
            return list(shown_row_values(dict(zip(names, values)), named=False, tables=["contacts"], columns=[f"c{i}" for i in range(len(values))]).values())

        self.assertNotIn("hunterdog", shown(None, "kim", "hunterdog"))
        self.assertNotIn("hunterdog", shown("https://a.test/login", "kim", "hunterdog", 3))
        self.assertNotIn("hunterdog", shown("kim@a.test", "hunterdog", "my bank"))
        self.assertEqual(shown(None, "https://a.test/", "Google", 3), [None, "https://a.test/", "Google", 3])
        self.assertEqual(shown(2, 17, "iPhone15", "iphone15"), [2, 17, "iPhone15", "iphone15"])
        self.assertEqual(shown(5, "lee135", "내일 3시에 만나요"), [5, "lee135", "내일 3시에 만나요"])


class CollectedDeletedRowTests(unittest.TestCase):
    PLACE = "Users/kim/AppData/Local/Google/Chrome/User Data/Default/History"

    def rows(self, build: Callable[[sqlite3.Connection], object]) -> tuple[list[dict[str, object]], Counter[str]]:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            path = root / self.PLACE
            path.parent.mkdir(parents=True)
            connection = open_database(path)
            connection.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER, last_visit_time INTEGER)")
            for number in range(1, 5):
                connection.execute("INSERT INTO urls VALUES(?, ?, 't', 1, 13071000000000000)", (number, f"https://a.test/{number}?token=secret{number}"))
            connection.execute("DELETE FROM urls WHERE id = 4")
            build(connection)
            connection.close()
            live = Counter(row.artifact_type for row in collect_rows(WindowsBrowserArtifactsProvider(), root))
            return [row.details for row in collect_rows(DeletedDatabaseRowsProvider(), root)], live

    def test_deleted_rows_are_a_list_of_their_own(self) -> None:
        [row], live = self.rows(lambda connection: None)
        self.assertEqual((row["table_name"], row["rowid"], row["deleted_row_state"]), ("urls", 4, "deleted"))
        self.assertEqual(row["recovered_values"]["url"], "https://a.test/4?token=[가림]")  # type: ignore[index]
        self.assertEqual((live["browser-history"], live["sqlite-deleted-record"]), (3, 0))

    def test_a_row_of_an_unknown_table_has_no_column_names(self) -> None:
        def rebuild(connection: sqlite3.Connection) -> None:
            connection.execute("CREATE TABLE gone(x)")
            connection.execute("DROP TABLE gone")

        [row], _live = self.rows(rebuild)
        self.assertEqual((row["table_name"], row["table_label"]), ("", "모름(모양이 맞는 표: urls)"))
        self.assertEqual(list(row["recovered_values"]), [f"{i}번째 값" for i in range(1, 6)])  # type: ignore[call-overload]
        self.assertIn("확인할 수 없어", str(row["evidence_note"]))

    def test_other_tables_are_only_counted(self) -> None:
        def add(connection: sqlite3.Connection) -> None:
            connection.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, value TEXT)")
            connection.executemany("INSERT INTO notes VALUES(?, ?)", [(i, f"private text {i}") for i in range(5)])
            connection.execute("DELETE FROM notes WHERE id > 2")

        rows, _live = self.rows(add)
        self.assertNotIn("private text", json.dumps(rows, ensure_ascii=False, default=str))


if __name__ == "__main__":
    unittest.main()
