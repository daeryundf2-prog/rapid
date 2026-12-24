"""The command line text search reads evidence text in its own encoding, whichever byte window it starts in."""

from __future__ import annotations

import sqlite3
import tempfile
import time
import unicodedata
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.core.source_reader.search import (
    search_plain_text_source_stream,
    search_sqlite_source,
)
from rapidtriage.core.source_reader.sqlite_tables import build_sqlite_table_preview

TEXT = "가나다 비밀번호 확인\r\n" * 60


class TextWindowTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "memo.log"

    def search(self, offset: int, size: int, keyword: str = "비밀번호") -> tuple[list[dict[str, object]], dict[str, object]]:
        return search_plain_text_source_stream(
            self.path, [keyword], relative_path="memo.log", limit=1000, context=5, byte_offset=offset, max_search_bytes=size
        )

    def hits(self, size: int, keyword: str = "비밀번호") -> int:
        """Hits of all windows, each started where the one before says it ended."""
        offset = found = 0
        while True:
            matches, summary = self.search(offset, size, keyword)
            found += len(matches)
            if not summary["stream_truncated"]:
                return found
            self.assertGreater(summary["next_byte_offset"], offset)
            offset = summary["next_byte_offset"]

    def test_every_hit_is_found_once_whatever_the_window(self) -> None:
        for codec in ("cp949", "utf-8", "utf-8-sig", "utf-16"):
            self.path.write_bytes(TEXT.encode(codec))
            for size in (1, 7, 64, 101, 1_000_000):
                if codec == "utf-16" and size < 1_000_000:
                    continue
                with self.subTest(codec=codec, size=size):
                    self.assertEqual(self.hits(size), 60)

    def test_a_decomposed_name_across_two_windows_is_found(self) -> None:
        self.path.write_bytes(unicodedata.normalize("NFD", TEXT).encode())
        self.assertEqual(self.hits(50), 60)

    def test_a_window_that_starts_inside_a_character(self) -> None:
        self.path.write_bytes(TEXT.encode("cp949"))
        for offset in range(12):
            with self.subTest(offset=offset):
                self.assertGreaterEqual(len(self.search(offset, 400)[0]), 10)

    def test_a_log_that_goes_on_in_cp949(self) -> None:
        self.path.write_bytes("시작 utf-8\n".encode() * 10 + TEXT.encode("cp949"))
        self.assertEqual(self.search(200, 100_000)[1]["text_encoding"], "cp949")
        self.assertGreater(len(self.search(200, 100_000)[0]), 50)

    def test_a_file_that_mixes_code_pages_is_read_line_by_line(self) -> None:
        quoted = "He said \u201cHello\u201d to her\n".encode("cp1252")
        self.path.write_bytes(quoted * 100 + "송금 확인\n".encode() * 3 + "비밀번호 b\n".encode("cp949") * 4)
        for size in (50, 333, 1_000_000):
            for keyword, count in (("송금", 3), ("비밀번호", 4), ("hello", 100), ("said", 100)):
                with self.subTest(size=size, keyword=keyword):
                    self.assertEqual(self.hits(size, keyword), count)
        self.assertEqual(self.search(0, 1_000_000)[1]["text_encoding"], "cp949+utf-8")
        found = self.search(0, 1_000_000, "송금")[0]
        self.assertEqual([match["line"] for match in found], [101, 102, 103])
        self.assertEqual(len({match["match_id"] for match in found}), 3)

    def test_a_large_damaged_file_without_line_ends_is_searched_quickly(self) -> None:
        self.path.write_bytes("needle 비밀 ".encode() * 30_000 + b"\xff" + "needle 송금 ".encode("cp949") * 30_000)
        started = time.monotonic()
        for keyword in ("비밀", "송금", "needle"):
            found = [match["window_offset"] for match in self.search(0, 2_000_000, keyword)[0]]
            self.assertEqual((len(found), len(set(found)), found), (1000, 1000, sorted(found)))
        # WHY: decoding the evidence line again for every hit took about a minute; reading it once takes well under a second.
        self.assertLess(time.monotonic() - started, 5)

    def test_utf8_with_a_damaged_byte_stays_utf8(self) -> None:
        self.path.write_bytes(TEXT.encode() + b"\xff\n" + TEXT.encode())
        matches, summary = self.search(0, 100_000)
        self.assertEqual((len(matches), summary["text_encoding"]), (120, "utf-8"))


class SqliteRowNumberTests(unittest.TestCase):
    def test_a_column_named_rowid_is_not_the_row_number(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.db"
            with closing(sqlite3.connect(path)) as connection:
                connection.execute("CREATE TABLE r(RowId TEXT, body TEXT, v REAL)")
                connection.execute("INSERT INTO r VALUES('user value', 'needle', -9e999)")
                connection.execute("CREATE TABLE w(rowid TEXT PRIMARY KEY, body TEXT) WITHOUT ROWID")
                connection.execute("INSERT INTO w VALUES('key', 'needle')")
                connection.commit()
            matches, _summary = search_sqlite_source(path, ["needle"], relative_path="a.db", limit=10, context=5)
            self.assertEqual({match["table"]: match["rowid"] for match in matches}, {"r": 1, "w": ""})
            (row,) = build_sqlite_table_preview(path, table="r", offset=0, limit=5)["rows"]
            self.assertEqual((row["rowid"], row["values"]["RowId"], row["values"]["v"]), (1, "user value", "-Infinity"))


if __name__ == "__main__":
    unittest.main()
