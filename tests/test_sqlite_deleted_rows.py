"""Rows deleted from SQLite databases: every one given existed with exactly these values, and none that still exists is given."""

from __future__ import annotations

import json
import random
import struct
import tempfile
import tracemalloc
import unittest
from collections import defaultdict
from pathlib import Path

from rapidtriage.api.app.sqlite import build_sqlite_deleted_rows
from rapidtriage.artifacts import collect_rows
from rapidtriage.artifacts.cloud_sync import CloudSyncClientsProvider
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from rapidtriage.core.sqlite_wal import DeletedRows, read_deleted_rows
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
        for table in row.tables:  # type: ignore[attr-defined]
            for rowid, versions in self.versions[table].items():
                if row.rowid in (None, rowid) and any(all(version[index] == value for index, value in known) for version in versions):  # type: ignore[attr-defined]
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
                        if row.rowid is not None and len(row.tables) == 1 and not row.lost:
                            self.assertNotEqual(tuple(map(typed, row.values.values())), history.present[row.tables[0]].get(row.rowid))
                if not changes:
                    deleted += len(history.deleted)
                    given += len(set().union(*(history.matches(row) for row in rows)) & history.deleted)
        self.assertGreater(given, deleted * 0.4)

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
            self.assertEqual(row.values["url"], f"https://example.test/{row.rowid}")
            self.assertEqual(row.lost, ("body",) if row.rowid % 3 else ())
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
                    self.assertEqual(str(row.values["url"]).rpartition("-")[2], str(row.values["title"]).rpartition(" ")[2])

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
        self.assertIn(read_deleted_rows(self.path).status, ("not-sqlite", "unreadable", "read"))


class CollectedDeletedRowTests(unittest.TestCase):
    def rows(self, provider: object, place: str, build: object) -> list[object]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / place
            path.parent.mkdir(parents=True)
            build(path)  # type: ignore[operator]
            return [row for row in collect_rows(provider, Path(folder).resolve()) if row.artifact_type == "sqlite-deleted-record"]  # type: ignore[attr-defined]

    def test_browser_history_gives_deleted_rows(self) -> None:
        def build(path: Path) -> None:
            connection = open_database(path)
            connection.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER, last_visit_time INTEGER)")
            for number in range(1, 5):
                connection.execute("INSERT INTO urls VALUES(?, ?, 't', 1, 13071000000000000)", (number, f"https://a.test/{number}?token=secret{number}"))
            connection.execute("DELETE FROM urls WHERE id = 4")
            connection.close()

        [row] = self.rows(WindowsBrowserArtifactsProvider(), "Users/kim/AppData/Local/Google/Chrome/User Data/Default/History", build)
        details = row.details  # type: ignore[attr-defined]
        self.assertEqual((details["table_name"], details["rowid"], details["deleted_row_state"]), ("urls", 4, "deleted"))
        self.assertEqual(details["recovered_values"]["url"], "https://a.test/4?token=[가림]")

    def test_the_viewer_gets_plain_values(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "t.db"
            connection = open_database(path)
            connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, data BLOB)")
            connection.executemany("INSERT INTO t VALUES(?, ?, ?)", [(i, f"name {i}", bytes(100)) for i in range(1, 4)])
            connection.execute("DELETE FROM t WHERE id = 3")
            connection.close()
            payload = json.loads(json.dumps(build_sqlite_deleted_rows(path)))
        [row] = payload["rows"]
        self.assertEqual(row["values"], {"id": 3, "name": "name 3", "data": {"blob_bytes": 100, "hex": "00" * 32}})
        self.assertEqual((payload["status"], row["table_name"], row["row_complete"], payload["limits_ko"]), ("read", "t", True, []))

    def test_secret_tables_are_left_out(self) -> None:
        def build(path: Path) -> None:
            connection = open_database(path)
            connection.execute(CLOUD_ENTRY)
            connection.execute("CREATE TABLE auth_tokens(id INTEGER PRIMARY KEY, value TEXT)")
            connection.executemany("INSERT INTO auth_tokens VALUES(?, ?)", [(i, f"ya29.secret-{i}") for i in range(5)])
            connection.execute("DELETE FROM auth_tokens WHERE id > 2")
            connection.close()
            self.assertTrue(read_deleted_rows(path).rows)

        self.assertEqual(self.rows(CloudSyncClientsProvider(), "Users/kim/AppData/Local/Google/Drive/user_default/snapshot.db", build), [])


if __name__ == "__main__":
    unittest.main()
