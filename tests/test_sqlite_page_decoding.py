"""SQLite page, record, freeblock and freelist decoding, against databases written by SQLite itself."""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from rapidtriage.api.app.sqlite.database import sqlite_wal_sidecar_info
from rapidtriage.core.sqlite_wal.btree import (
    read_sqlite_varint,
    sqlite_page_profile,
    sqlite_record_preview,
)
from rapidtriage.core.sqlite_wal.freelist import (
    sqlite_freelist_deleted_table_rows,
    sqlite_freelist_profile,
)
from rapidtriage.core.sqlite_wal.schema import (
    sqlite_cell_schema_mapping,
    sqlite_database_header_profile,
    sqlite_schema_profile,
    sqlite_schema_rootpage_map,
)
from rapidtriage.core.sqlite_wal.trusted_diff import (
    sqlite_candidate_matches_trusted_row,
)
from rapidtriage.core.sqlite_wal.wal_frames import parse_sqlite_wal_file

PAGE = 1024


def open_database(path: Path, encoding: str = "UTF-8") -> sqlite3.Connection:
    connection = sqlite3.connect(path, isolation_level=None)
    # WHY: some distributions build SQLite with secure_delete on, which zeroes deleted content.
    for pragma in (f"page_size={PAGE}", "auto_vacuum=0", "secure_delete=0", f"encoding='{encoding}'"):
        connection.execute(f"PRAGMA {pragma}")
    return connection


def page_of(data: bytes, number: int) -> bytes:
    return data[(number - 1) * PAGE : number * PAGE]


def values_of(record: dict) -> list[object]:
    """Record values as Python objects; blobs come back as the previewed bytes."""
    result: list[object] = []
    for value in record["values_preview"]:
        if value["type"] == "text":
            result.append(value["text_preview"])
        elif value["type"] == "blob":
            result.append(bytes.fromhex(value["preview_hex"]))
        else:
            result.append(value["value"])
    return result


def write_wal_header(page_size: int = PAGE, magic: int = 0x377F0682) -> bytes:
    return struct.pack(">IIIIIIII", magic, 3007000, page_size, 7, 0x11111111, 0x22222222, 0, 0)


def wal_checksum(data: bytes, order: str, seed: tuple[int, int] = (0, 0)) -> tuple[int, int]:
    """File format 4.2: the running sums over pairs of 32-bit words."""
    s0, s1 = seed
    words = struct.unpack(f"{order}{len(data) // 4}I", data)
    for first, second in zip(words[::2], words[1::2]):
        s0 = (s0 + first + s1) & 0xFFFFFFFF
        s1 = (s1 + second + s0) & 0xFFFFFFFF
    return s0, s1


class DatabaseCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "evidence.db"


class RecordDecodingTests(DatabaseCase):
    """SQLite file format 1.6 (B-tree pages), 2.1 (record format, serial types)."""

    ROWS: tuple[tuple[int, tuple[object, ...]], ...] = (
        (-(1 << 63), (1, 2, 3, 4, 5)),
        (-1, (5, 4, 3, 2, 1)),
        (1, (None, 0, 1, -2, 127)),
        (127, (-128, 128, -32768, 32767, 300)),
        (128, (-32769, 8388607, -8388608, 70000, -70000)),
        (16384, (8388608, -8388609, 2147483647, -2147483648, 16909060)),
        (1 << 40, (2147483648, -2147483649, 140737488355327, -140737488355328, 1108152157446)),
        ((1 << 62) + 5, (140737488355328, -140737488355329, (1 << 63) - 1, -(1 << 63), 72623859790382856)),
        ((1 << 63) - 1, (1.5, -0.1, "caf\u00e9 \ud55c\uae00", b"\x00\xff\x01", "")),
    )

    def test_every_serial_type_and_rowid_width(self) -> None:
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("CREATE TABLE t(a, b, c, d, e)")
            for rowid, values in self.ROWS:
                connection.execute("INSERT INTO t(rowid, a, b, c, d, e) VALUES(?, ?, ?, ?, ?, ?)", (rowid, *values))
        profile = sqlite_page_profile(page_number=2, page=page_of(self.path.read_bytes(), 2), page_size=PAGE)
        self.assertEqual(profile["page_type"], "leaf-table-btree-page")
        cells = profile["cell_profile"]["cells"]
        self.assertEqual([(cell["rowid"], tuple(values_of(cell["record_profile"]))) for cell in cells], list(self.ROWS))
        self.assertEqual({cell["status"] for cell in cells}, {"parsed"})
        types = {entry["serial_type"] for cell in cells for entry in cell["record_profile"]["serial_types"]}
        self.assertLessEqual(set(range(10)), types)

    def test_first_page_header_starts_after_the_database_header(self) -> None:
        """1.3: page 1 holds the 100-byte database header; its cell offsets still count from the page start."""
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY)")
            connection.execute("CREATE INDEX by_id ON visits(id)")
        profile = sqlite_page_profile(page_number=1, page=page_of(self.path.read_bytes(), 1), page_size=PAGE)
        self.assertEqual(profile["header_offset"], 100)
        self.assertEqual(
            [values_of(cell["record_profile"]) for cell in profile["cell_profile"]["cells"]],
            [
                ["table", "visits", "visits", 2, "CREATE TABLE visits(id INTEGER PRIMARY KEY)"],
                ["index", "by_id", "visits", 3, "CREATE INDEX by_id ON visits(id)"],
            ],
        )

    def test_varint_boundaries(self) -> None:
        """1.6: seven bits per byte, except that a ninth byte contributes all eight."""
        for raw, value in (
            ("7f", 127), ("8100", 128), ("ff7f", 16383), ("818000", 16384), ("ffffffffffffff7f", (1 << 56) - 1),
            ("80c080808080808000", 1 << 56), ("bfffffffffffffffff", (1 << 63) - 1),
        ):
            with self.subTest(raw=raw):
                data = b"\xaa" + bytes.fromhex(raw) + b"\x55"
                varint = read_sqlite_varint(data, 1)
                self.assertEqual((varint.value, varint.next_offset), (value, 1 + len(raw) // 2))
                with self.assertRaises(ValueError):
                    read_sqlite_varint(data, 1, len(raw) // 2)

    def test_damaged_record_is_never_reported_as_parsed(self) -> None:
        good = bytes([4, 23, 2, 18]) + b"alpha" + b"\x01\x2c" + b"\xde\xad\xbe"
        self.assertEqual(values_of(sqlite_record_preview(good)), ["alpha", 300, b"\xde\xad\xbe"])
        cut = sqlite_record_preview(good[:-1])
        self.assertEqual(cut["status"], "parsed-with-anomalies")
        self.assertEqual(cut["values_preview"][1]["value"], 300)
        self.assertEqual(cut["values_preview"][2], {"status": "truncated", "serial_type": 18, "available_bytes": 2})
        reserved = sqlite_record_preview(bytes([3, 10, 1, 5]))
        self.assertEqual(reserved["anomalies"], ["reserved-or-unsupported-serial-type"])
        self.assertEqual(sqlite_record_preview(good[:3])["status"], "truncated-record-header")
        self.assertEqual(sqlite_record_preview(bytes([3, 23, 0x81]) + b"alpha")["status"], "invalid-serial-type-varint")
        self.assertEqual(sqlite_record_preview(b"\x81")["status"], "invalid-header-varint")

    def test_long_values_are_hashed_whole(self) -> None:
        text, blob = "u" * 300, bytes(range(200))
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("CREATE TABLE t(a, b)")
            connection.execute("INSERT INTO t VALUES(?, ?)", (text, blob))
        profile = sqlite_page_profile(page_number=2, page=page_of(self.path.read_bytes(), 2), page_size=PAGE)
        first, second = profile["cell_profile"]["cells"][0]["record_profile"]["values_preview"]
        self.assertEqual((first["text_preview"], first["size_bytes"], first["truncated"]), ("u" * 128, 300, True))
        self.assertEqual(first["sha256"], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual((second["preview_hex"], second["size_bytes"], second["truncated"]), (blob[:128].hex(), 200, True))
        self.assertEqual(second["sha256"], hashlib.sha256(blob).hexdigest())

    def test_a_cut_preview_ends_at_a_whole_character(self) -> None:
        """The stored text has no U+FFFD, so its shortened preview must not show one."""
        for encoding, codec in (("UTF-8", "utf-8"), ("UTF-16le", "utf-16-le"), ("UTF-16be", "utf-16-be")):
            for text in ("\ud55c\uae00" * 60, "a" + "\U0001f600" * 60, "u" * 300):
                with self.subTest(encoding=encoding, text=text[:2]):
                    self.path.unlink(missing_ok=True)
                    with contextlib.closing(open_database(self.path, encoding)) as connection:
                        connection.execute("CREATE TABLE t(a)")
                        connection.execute("INSERT INTO t VALUES(?)", (text,))
                    cell = sqlite_page_profile(
                        page_number=2, page=page_of(self.path.read_bytes(), 2), page_size=PAGE, text_encoding=codec
                    )["cell_profile"]["cells"][0]
                    value = cell["record_profile"]["values_preview"][0]
                    self.assertEqual(text[: len(value["text_preview"])], value["text_preview"])
                    self.assertGreater(len(value["text_preview"].encode(codec)), 124)
                    self.assertTrue(value["truncated"])
        damaged = sqlite_record_preview(bytes([2, 23]) + b"\xff" + "\uae00".encode()[:2] + b"ab")
        self.assertEqual(values_of(damaged), ["\ufffd\ufffdab"])

    def test_large_payload_keeps_the_local_part_and_names_the_first_overflow_page(self) -> None:
        """1.6: with P > X = U-35 a cell keeps K or M bytes, then a 4-byte page number; U excludes the reserved bytes."""
        for reserved in (0, 32):
            for size in (900, 960, 1000, 1700, 2200, 5000):
                with self.subTest(reserved=reserved, size=size):
                    self.new_database_with_reserved_bytes(reserved)
                    blob = bytes(i * 31 % 251 for i in range(size))
                    with contextlib.closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                        connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a, b)")
                        connection.execute("BEGIN")
                        connection.execute("INSERT INTO t VALUES(1, 'x', 'OTHER-ROW')")
                        connection.execute("INSERT INTO t VALUES(2, 'y', ?)", (blob,))
                        connection.execute("COMMIT")
                        self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                    data = self.path.read_bytes()
                    cells = sqlite_page_profile(
                        page_number=2, page=page_of(data, 2), page_size=PAGE, reserved_bytes=reserved
                    )["cell_profile"]["cells"]
                    cell = cells[-1]
                    self.assertEqual((cell["rowid"], cell["record_profile"]["values_preview"][1]["text_preview"]), (2, "y"))
                    payload = page_of(data, 2)[cell["payload_offset"] :][: cell["local_payload_bytes"]]
                    self.assertEqual(cell["payload_sha256"], hashlib.sha256(payload).hexdigest())
                    following = cell["overflow_page"]
                    self.assertEqual(following is not None, cell["payload_length"] > PAGE - reserved - 35)
                    self.assertEqual(cell["anomalies"], ["payload-continues-on-overflow-pages"] if following else [])
                    while following:
                        page = page_of(data, following)
                        payload += page[4 : PAGE - reserved]
                        following = int.from_bytes(page[:4], "big")
                    self.assertEqual(payload[: cell["payload_length"]][-size:], blob)

    def new_database_with_reserved_bytes(self, reserved: int) -> None:
        self.path.unlink(missing_ok=True)
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("PRAGMA user_version=1")
        data = bytearray(self.path.read_bytes())
        # WHY: SQLite has no SQL for the reserved size, but it keeps the value of an empty database (format 1.3.4).
        data[20] = reserved
        data[105:107] = (PAGE - reserved).to_bytes(2, "big")
        self.path.write_bytes(bytes(data))

    def test_damaged_cell_pointers(self) -> None:
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("CREATE TABLE t(a)")
            connection.executemany("INSERT INTO t VALUES(?)", [("one",), ("two",), ("three",)])
        page = bytearray(page_of(self.path.read_bytes(), 2))
        page[8:10] = (PAGE).to_bytes(2, "big")
        page[PAGE - 1] = 0x81
        page[10:12] = (PAGE - 1).to_bytes(2, "big")
        cells = sqlite_page_profile(page_number=2, page=bytes(page), page_size=PAGE)["cell_profile"]["cells"]
        self.assertEqual([cell["status"] for cell in cells], ["invalid-cell-offset", "invalid-varint", "parsed"])
        self.assertEqual(values_of(cells[2]["record_profile"]), ["three"])
        page[3:5] = (0xFFFF).to_bytes(2, "big")
        damaged = sqlite_page_profile(page_number=2, page=bytes(page), page_size=PAGE)
        self.assertEqual(damaged["cell_profile"]["anomalies"], ["cell-pointer-array-out-of-range"])


class ColumnMappingTests(DatabaseCase):
    """The columns of a table are matched to record values by position (file format 2.3 and 2.4)."""

    def first_row(self, *statements: str) -> dict[str, dict]:
        with contextlib.closing(open_database(self.path)) as connection:
            for statement in statements:
                connection.execute(statement)
        table = next(iter(sqlite_schema_rootpage_map(sqlite_schema_profile(self.path)).values()))
        page = page_of(self.path.read_bytes(), table["rootpage"])
        cell = sqlite_page_profile(page_number=2, page=page, page_size=PAGE)["cell_profile"]["cells"][0]
        mapping = sqlite_cell_schema_mapping(cell, table)
        self.assertEqual(mapping["anomalies"], [])
        return {column["name"]: column for column in mapping["columns"]}

    def test_stored_generated_column_does_not_shift_the_next_one(self) -> None:
        """gencol.html 2.1: a STORED generated column is in the record, a VIRTUAL one is not."""
        columns = self.first_row(
            "CREATE TABLE t(sender TEXT, tag TEXT AS (sender || '!') STORED, n INT AS (7), receiver TEXT)",
            "INSERT INTO t(sender, receiver) VALUES('kim', 'lee')",
        )
        self.assertEqual({name: c["value_preview"]["text_preview"] for name, c in columns.items()},
                         {"sender": "kim", "tag": "kim!", "receiver": "lee"})

    def test_only_an_integer_primary_key_is_the_rowid(self) -> None:
        """File format 2.3: the NULL of an INTEGER PRIMARY KEY stands for the rowid; other NULL keys are NULL."""
        for name, definition, alias in (
            ("rowid alias", "k INTEGER PRIMARY KEY, v", 41), ("text key", "k TEXT PRIMARY KEY, v", None),
            ("int key", "k INT PRIMARY KEY, v", None), ("two columns", "k INTEGER, v, PRIMARY KEY(k, v)", None),
        ):
            with self.subTest(name):
                self.path = self.root / f"{name}.db"
                columns = self.first_row(f"CREATE TABLE t({definition})", "INSERT INTO t(rowid, v) VALUES(41, 'x')")
                self.assertEqual(columns["k"]["value_preview"]["type"], "null")
                self.assertEqual(columns["k"].get("rowid_alias_value"), alias)


class FreeblockTests(DatabaseCase):
    """SQLite file format 1.6: a freeblock is a 2-byte next offset, a 2-byte size (header included), then old content."""

    def delete_and_profile(self, *rowids: int) -> tuple[bytes, dict]:
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, url TEXT, visits INTEGER)")
            connection.execute("BEGIN")
            connection.executemany(
                "INSERT INTO t VALUES(?, ?, ?)", [(i, f"https://example.test/{i}", 1000 + i) for i in range(1, 8)]
            )
            connection.execute("COMMIT")
            before = page_of(self.path.read_bytes(), 2)
            connection.execute("BEGIN")
            for rowid in rowids:
                connection.execute("DELETE FROM t WHERE id = ?", (rowid,))
            connection.execute("COMMIT")
        return before, sqlite_page_profile(page_number=2, page=page_of(self.path.read_bytes(), 2), page_size=PAGE)

    def test_deleted_neighbours_leave_a_candidate_with_the_original_values(self) -> None:
        # WHY: SQLite stores rows from the page end downwards, so row 3 lies below row 2. Freed in this order,
        # row 2 joins the freeblock of row 3 and keeps all its bytes.
        before, after = self.delete_and_profile(3, 2)
        offsets = {cell["rowid"]: cell["cell_offset"] for cell in
                   sqlite_page_profile(page_number=2, page=before, page_size=PAGE)["cell_profile"]["cells"]}
        blocks = after["freeblock_profile"]["blocks"]
        self.assertEqual([(b["offset"], b["size_bytes"]) for b in blocks], [(offsets[3], offsets[1] - offsets[3])])
        self.assertEqual([cell["rowid"] for cell in after["cell_profile"]["cells"]], [1, 4, 5, 6, 7])
        candidates = after["deleted_record_candidate_profile"]["candidates"]
        self.assertEqual([(c["rowid"], c["cell_offset"], c["cell_end_offset"]) for c in candidates], [(2, offsets[2], offsets[1])])
        self.assertEqual(values_of(candidates[0]["record_profile"]), [None, "https://example.test/2", 1002])

    def test_candidate_rowid_is_signed(self) -> None:
        page = self.page_with_freeblock_body(bytes([10]) + b"\xff" * 9 + bytes([4, 0, 23, 1]) + b"ghost\x03")
        candidates = sqlite_page_profile(page_number=2, page=page, page_size=PAGE)["deleted_record_candidate_profile"]["candidates"]
        self.assertEqual([c["rowid"] for c in candidates], [-1])

    def test_a_payload_longer_than_its_record_is_not_a_candidate(self) -> None:
        """2.1: a record is a header and one value per serial type, so the lengths must add up to the payload length."""
        page = self.page_with_freeblock_body(bytes([16, 1, 2, 0]) + bytes([10, 77, 4, 0, 23, 1]) + b"ghost\x03")
        candidates = sqlite_page_profile(page_number=2, page=page, page_size=PAGE)["deleted_record_candidate_profile"]["candidates"]
        self.assertEqual([(c["rowid"], values_of(c["record_profile"])) for c in candidates], [(77, [None, "ghost", 3])])

    def page_with_freeblock_body(self, body: bytes) -> bytes:
        page = bytearray(PAGE)
        page[0] = 0x0D
        struct.pack_into(">HHHB", page, 1, 100, 0, 900, 0)
        struct.pack_into(">HH", page, 100, 0, 48)
        page[104 : 104 + len(body)] = body
        return bytes(page)

    def test_separate_freeblocks_are_chained_in_page_order(self) -> None:
        before, after = self.delete_and_profile(2, 5)
        offsets = {cell["rowid"]: cell["cell_offset"] for cell in
                   sqlite_page_profile(page_number=2, page=before, page_size=PAGE)["cell_profile"]["cells"]}
        profile = after["freeblock_profile"]
        self.assertEqual([b["offset"] for b in profile["blocks"]], [offsets[5], offsets[2]])
        self.assertEqual(profile["total_freeblock_bytes"], offsets[4] - offsets[5] + offsets[1] - offsets[2])
        self.assertEqual(profile["anomalies"], [])

    def test_freeblock_header_is_not_read_as_a_row(self) -> None:
        page = bytearray(PAGE)
        page[0] = 0x0D
        struct.pack_into(">HHHB", page, 1, 100, 0, 900, 0)
        struct.pack_into(">HH", page, 100, 0x0270, 0x0208)
        struct.pack_into(">HH", page, 0x0270, 0, 4)
        profile = sqlite_page_profile(page_number=2, page=bytes(page), page_size=PAGE)
        self.assertEqual(profile["freeblock_profile"]["total_freeblock_bytes"], 524)
        self.assertEqual(profile["deleted_record_candidate_profile"]["candidates"], [])

    def test_damaged_chains_stop_with_a_reason(self) -> None:
        def anomalies(first: int, *blocks: tuple[int, int, int]) -> tuple[list[str], int]:
            page = bytearray(PAGE)
            page[0] = 0x0D
            struct.pack_into(">HHHB", page, 1, first, 0, 900, 0)
            for offset, following, size in blocks:
                struct.pack_into(">HH", page, offset, following, size)
            profile = sqlite_page_profile(page_number=2, page=bytes(page), page_size=PAGE)["freeblock_profile"]
            return profile["anomalies"], profile["freeblock_count"]

        self.assertEqual(anomalies(200, (200, 300, 20), (300, 0, 30)), ([], 2))
        self.assertEqual(anomalies(200, (200, 200, 20)), (["freeblock-loop-detected"], 1))
        self.assertEqual(anomalies(300, (300, 200, 20), (200, 0, 20)), (["freeblock-offset-not-increasing"], 1))
        self.assertEqual(anomalies(200, (200, PAGE - 3, 20)), (["freeblock-offset-out-of-range"], 1))
        self.assertEqual(anomalies(7), (["freeblock-offset-out-of-range"], 0))
        self.assertEqual(anomalies(200, (200, 300, 3), (300, 0, 20)), (["freeblock-size-too-small"], 1))
        self.assertEqual(anomalies(1000, (1000, 0, 25)), (["freeblock-extends-past-page"], 1))
        self.assertEqual(anomalies(1000, (1000, 0, 24)), ([], 1))


class FreelistTests(DatabaseCase):
    """SQLite file format 1.5: trunk page = next trunk, leaf count, leaf page numbers (4-byte big-endian each)."""

    def build(self, rows: int = 60) -> dict[int, tuple[object, ...]]:
        inserted = {i: (None, f"https://example.test/{i:04d}/" + "p" * 90, i * 7 - 100) for i in range(1, rows + 1)}
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("CREATE TABLE history(id INTEGER PRIMARY KEY, url TEXT, visits INTEGER)")
            connection.execute("BEGIN")
            connection.executemany("INSERT INTO history VALUES(?, ?, ?)", [(i, v[1], v[2]) for i, v in inserted.items()])
            connection.execute("COMMIT")
            connection.execute("DELETE FROM history")
            self.free_pages = connection.execute("PRAGMA freelist_count").fetchone()[0]
        return inserted

    def profile(self) -> dict:
        return sqlite_freelist_profile(self.path, sqlite_database_header_profile(self.path))

    def test_deleted_rows_come_back_with_their_own_rowid_and_values(self) -> None:
        inserted = self.build()
        profile = self.profile()
        self.assertEqual((profile["status"], profile["total_freelist_pages"]), ("parsed", self.free_pages))
        self.assertEqual(sum(1 + trunk["leaf_pointer_count"] for trunk in profile["trunk_pages"]), self.free_pages)
        rows = sqlite_freelist_deleted_table_rows(self.path, max_rows=1000)
        # WHY: SQLite overwrites only the trunk page; the other freed pages keep their rows.
        self.assertGreaterEqual(len(rows), 40)
        self.assertEqual(len({row["rowid"] for row in rows}), len(rows))
        data = self.path.read_bytes()
        for row in rows:
            with self.subTest(rowid=row["rowid"]):
                self.assertEqual(values_of(row), list(inserted[row["rowid"]]))
                self.assertEqual((row["byte_offset"]) // PAGE + 1, row["page_number"])
                url = inserted[row["rowid"]][1].encode()
                self.assertIn(url, data[row["byte_offset"] : row["byte_offset"] + len(url) + 12])
                self.assertEqual(row["table_guess"], "unknown")
        self.assertEqual(len(sqlite_freelist_deleted_table_rows(self.path, max_rows=7)), 7)

    def test_deleted_row_with_overflow_pages_shows_its_leading_values(self) -> None:
        """1.6: only the first part of a large payload is on the freed leaf page; the cut value says so."""
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("CREATE TABLE history(id INTEGER PRIMARY KEY, url TEXT, body TEXT)")
            connection.execute("BEGIN")
            connection.executemany("INSERT INTO history VALUES(?, ?, ?)", [(i, f"u{i}", "z" * 1500) for i in range(1, 40)])
            connection.execute("COMMIT")
            connection.execute("DELETE FROM history")
        rows = sqlite_freelist_deleted_table_rows(self.path)
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(row["values_preview"][1]["text_preview"], f"u{row['rowid']}")
            self.assertEqual(row["values_preview"][2]["status"], "truncated")

    def test_leaf_page_past_the_end_of_a_cut_file_keeps_the_other_rows(self) -> None:
        self.build()
        whole = {row["rowid"]: row for row in sqlite_freelist_deleted_table_rows(self.path, max_rows=1000)}
        last_page = self.path.stat().st_size // PAGE
        self.assertIn(last_page, {row["page_number"] for row in whole.values()})
        # WHY: SQLite needs a consistent page 1 to list the schema, so only the last byte is cut.
        self.path.write_bytes(self.path.read_bytes()[:-1])
        cut = {row["rowid"]: row for row in sqlite_freelist_deleted_table_rows(self.path, max_rows=1000)}
        self.assertEqual(cut, {key: row for key, row in whole.items() if row["page_number"] != last_page})

    def test_damaged_leaf_pointers_cannot_turn_live_or_repeated_rows_into_deletions(self) -> None:
        self.build()
        with contextlib.closing(open_database(self.path)) as db:
            db.execute("INSERT INTO history VALUES(700, 'https://live.example/', 1)")
            root = db.execute("SELECT rootpage FROM sqlite_schema WHERE name='history'").fetchone()[0]
        trunk = self.profile()["trunk_pages"][0]
        data = bytearray(self.path.read_bytes())
        pointer = (trunk["page_number"] - 1) * PAGE + 8
        for page in (1, root, trunk["page_number"], trunk["leaf_pages_preview"][1], 0, len(data) // PAGE + 1):
            with self.subTest(page=page):
                struct.pack_into(">I", data, pointer, page)
                self.path.write_bytes(data)
                damage = {}
                rows = sqlite_freelist_deleted_table_rows(self.path, max_rows=1000, damage=damage)
                self.assertTrue(rows)
                self.assertFalse(any(r["page_number"] in (1, root) for r in rows))
                self.assertEqual(len(rows), len({r["byte_offset"] for r in rows}))
                self.assertEqual(damage["freelist_pages_unreachable"], 1)

    def test_internal_table_root_is_not_a_freed_leaf(self) -> None:
        self.build()
        with contextlib.closing(open_database(self.path)) as db:
            db.execute("CREATE TABLE counter(id INTEGER PRIMARY KEY AUTOINCREMENT)")
            db.execute("INSERT INTO counter DEFAULT VALUES")
            root = db.execute("SELECT rootpage FROM sqlite_schema WHERE name='sqlite_sequence'").fetchone()[0]
        trunk = self.profile()["trunk_pages"][0]
        data = bytearray(self.path.read_bytes())
        struct.pack_into(">I", data, (trunk["page_number"] - 1) * PAGE + 8, root)
        self.path.write_bytes(data)
        damage = {}
        rows = sqlite_freelist_deleted_table_rows(self.path, max_rows=1000, damage=damage)
        self.assertTrue(rows)
        self.assertNotIn(root, {row["page_number"] for row in rows})
        self.assertEqual(damage["freelist_anomalies"], ["freelist-leaf-page-in-use"])

    def test_live_descendants_are_not_deleted_rows_of_another_table(self) -> None:
        with contextlib.closing(open_database(self.path)) as db:
            db.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)")
            db.execute("BEGIN")
            db.executemany("INSERT INTO urls VALUES(?, ?)", ((i, f"https://live.test/{i}/" + "x" * 90) for i in range(-1200, 1200)))
            db.execute("COMMIT")
            root = db.execute("SELECT rootpage FROM sqlite_schema WHERE name='urls'").fetchone()[0]
        self.build()
        trunk = self.profile()["trunk_pages"][0]
        data = bytearray(self.path.read_bytes())
        for right in (False, True):
            number = root
            while (page := page_of(data, number))[0] == 5:
                offset = 8 if right else struct.unpack_from(">H", page, 12)[0]
                number = struct.unpack_from(">I", page, offset)[0]
            self.assertNotEqual(number, root)
            struct.pack_into(">I", data, (trunk["page_number"] - 1) * PAGE + 8, number)
            self.path.write_bytes(data)
            damage = {}
            rows = sqlite_freelist_deleted_table_rows(self.path, damage=damage)
            self.assertEqual(len(rows), 20)
            self.assertNotIn(number, {row["page_number"] for row in rows})
            self.assertEqual(damage, {"freelist_pages_unreachable": 1, "freelist_anomalies": ["freelist-leaf-page-in-use"]})

    def test_rows_survive_a_trunk_chain_that_is_not_read_to_its_end(self) -> None:
        """1.5: the chain may have any number of trunks; the ones read before a limit or a damage stay valid."""
        inserted = self.build(rows=22000)
        profile = self.profile()
        self.assertEqual(profile["anomalies"], ["freelist-trunk-preview-limit-reached"])
        rows = sqlite_freelist_deleted_table_rows(self.path)
        self.assertEqual(len(rows), 20)
        for row in rows:
            self.assertEqual(values_of(row), list(inserted[row["rowid"]]))
        original = self.path.read_bytes()
        trunk = (profile["first_trunk_page"] - 1) * PAGE
        for position, value, expected in ((trunk, profile["first_trunk_page"], 20), (trunk, 0xFFFFFF, 20), (trunk + 4, PAGE, 0)):
            with self.subTest(position=position - trunk, value=value):
                data = bytearray(original)
                struct.pack_into(">I", data, position, value)
                self.path.write_bytes(bytes(data))
                self.assertEqual(len(sqlite_freelist_deleted_table_rows(self.path)), expected)

    def test_damaged_trunk_chain_is_reported(self) -> None:
        self.build()
        original = self.path.read_bytes()
        trunk = self.profile()["first_trunk_page"]
        offset = (trunk - 1) * PAGE

        def damaged(position: int, value: int) -> dict:
            data = bytearray(original)
            struct.pack_into(">I", data, position, value)
            self.path.write_bytes(bytes(data))
            return self.profile()

        self.assertEqual(damaged(offset, trunk)["anomalies"], ["freelist-trunk-loop-detected"])
        self.assertEqual(damaged(offset, len(original) // PAGE + 1)["anomalies"], ["freelist-trunk-page-out-of-range"])
        self.assertEqual(damaged(offset + 4, PAGE // 4 - 1)["anomalies"], ["freelist-leaf-count-exceeds-page"])
        self.assertEqual(damaged(offset + 4, PAGE // 4 - 2)["anomalies"], [])
        self.assertEqual(damaged(32, 0)["status"], "empty")


class DatabaseHeaderTests(DatabaseCase):
    """SQLite file format 1.3: header offsets; page size 1 means 65536."""

    def test_fields_written_by_sqlite(self) -> None:
        with contextlib.closing(open_database(self.path)) as connection:
            connection.execute("PRAGMA user_version=70000")
            connection.execute("PRAGMA application_id=252006675")
            connection.execute("CREATE TABLE t(a)")
            connection.execute("CREATE TABLE u(a)")
            schema_version = connection.execute("PRAGMA schema_version").fetchone()[0]
        header = sqlite_database_header_profile(self.path)
        self.assertEqual(
            {key: header[key] for key in ("page_size", "database_size_pages", "user_version", "application_id", "schema_cookie",
                                          "text_encoding", "first_freelist_trunk_page", "total_freelist_pages")},
            {"page_size": PAGE, "database_size_pages": 3, "user_version": 70000, "application_id": 252006675,
             "schema_cookie": schema_version, "text_encoding": 1, "first_freelist_trunk_page": 0, "total_freelist_pages": 0},
        )

    def test_page_size_encoding(self) -> None:
        for raw, status, size in ((1, "parsed", 65536), (512, "parsed", 512), (256, "invalid-page-size", 256), (1000, "invalid-page-size", 1000)):
            with self.subTest(raw=raw):
                self.path.write_bytes((b"SQLite format 3\x00" + raw.to_bytes(2, "big")).ljust(100, b"\x00"))
                header = sqlite_database_header_profile(self.path)
                self.assertEqual((header["status"], header["page_size"]), (status, size))
        self.path.write_bytes(b"SQLite format 3\x00".ljust(99, b"\x00"))
        self.assertEqual(sqlite_database_header_profile(self.path)["status"], "short-header")


class WalFrameTests(DatabaseCase):
    """SQLite file format 4.1: 32-byte WAL header, then 24-byte frame headers each followed by one page."""

    def test_frames_written_by_sqlite(self) -> None:
        with contextlib.closing(open_database(self.path)) as connection:
            if connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                self.skipTest("no WAL support on this file system")
            connection.execute("PRAGMA wal_autocheckpoint=0")
            connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
            connection.execute("INSERT INTO t VALUES(5, 'first')")
            connection.execute("UPDATE t SET a = 'second'")
            wal = self.root / "copy-wal"
            wal.write_bytes(Path(f"{self.path}-wal").read_bytes())
        parsed = parse_sqlite_wal_file(wal, max_frames=50)
        frames = parsed["frames"]
        self.assertEqual(parsed["header"]["page_size"], PAGE)
        self.assertEqual(len(frames), (wal.stat().st_size - 32) // (24 + PAGE))
        self.assertTrue(all(frame["salt_matches_header"] for frame in frames))
        history = [
            [(cell["rowid"], *values_of(cell["record_profile"])) for cell in frame["page_profile"]["cell_profile"]["cells"]]
            for frame in frames if frame["page_number"] == 2
        ]
        self.assertEqual(history, [[], [(5, None, "first")], [(5, None, "second")]])
        self.assertEqual(frames[-1]["commit_db_size_pages"], 2)

    def wal_of_a_database(self) -> bytes:
        with contextlib.closing(open_database(self.path)) as connection:
            if connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                self.skipTest("no WAL support on this file system")
            connection.execute("PRAGMA wal_autocheckpoint=0")
            connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
            connection.execute("INSERT INTO t VALUES(5, 'first')")
            self.main_file = self.path.read_bytes()
            return Path(f"{self.path}-wal").read_bytes()

    def test_frames_that_sqlite_would_not_apply_are_marked(self) -> None:
        """4.2: a frame is valid when its salts match and the running checksum of all frames up to it matches."""
        data = self.wal_of_a_database()
        size = 24 + PAGE
        count = (len(data) - 32) // size
        self.assertGreater(count, 2)
        wal = self.root / "x-wal"

        def states(content: bytes) -> tuple[bool, list[bool]]:
            wal.write_bytes(content)
            parsed = parse_sqlite_wal_file(wal, max_frames=50)
            return parsed["header"]["checksum_valid"], [frame["checksum_valid"] for frame in parsed["frames"]]

        self.assertEqual(states(data), (True, [True] * count))
        damaged = bytearray(data)
        damaged[32 + size + 24 + 500] ^= 0x01
        self.assertEqual(states(bytes(damaged)), (True, [True] + [False] * (count - 1)))
        swapped = data[:32] + data[32 + size : 32 + 2 * size] + data[32 : 32 + size] + data[32 + 2 * size :]
        self.assertEqual(states(swapped), (True, [False] * count))
        header = bytearray(data)
        header[15] ^= 0x01
        self.assertEqual(states(bytes(header)), (False, [False] * count))

        # WHY: the reference is SQLite itself: it recovers the database from the frames before the damage.
        database = self.root / "x"
        for content, rows in ((data, [(5, "first")]), (bytes(damaged), None)):
            database.write_bytes(self.main_file)
            wal.write_bytes(content)
            (self.root / "x-shm").unlink(missing_ok=True)
            with contextlib.closing(sqlite3.connect(database)) as connection:
                if rows is None:
                    with self.assertRaises(sqlite3.OperationalError):
                        connection.execute("SELECT id, a FROM t").fetchall()
                else:
                    self.assertEqual(connection.execute("SELECT id, a FROM t").fetchall(), rows)

    def test_damaged_page_size_gives_no_frames(self) -> None:
        """4.1: the page size field is the size itself (65536 included); SQLite ignores a WAL with another value."""
        wal = self.root / "x-wal"
        for size, status, frames in ((65536, "parsed", 1), (0, "invalid-page-size", 0), (1000, "invalid-page-size", 0), (1, "invalid-page-size", 0)):
            with self.subTest(size=size):
                wal.write_bytes(write_wal_header(size) + bytes(24 + 65536))
                parsed = parse_sqlite_wal_file(wal, max_frames=3)
                self.assertEqual((parsed["status"], len(parsed["frames"]), parsed["header"]["page_size"]), (status, frames, size))
                self.assertEqual(parsed["estimated_frame_count"], frames)
                side = sqlite_wal_sidecar_info(wal)["header"]
                self.assertEqual((side["status"], side["page_size"], side["estimated_frame_count"]), (status, size, frames))

    def test_text_uses_the_encoding_of_the_database_header(self) -> None:
        """1.3.13: the header field at offset 56 is 1 for UTF-8, 2 for UTF-16le and 3 for UTF-16be."""
        for encoding in ("UTF-8", "UTF-16le", "UTF-16be"):
            with self.subTest(encoding=encoding):
                self.path = self.root / f"{encoding}.db"
                with contextlib.closing(open_database(self.path, encoding)) as connection:
                    connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
                    connection.execute("BEGIN")
                    connection.executemany("INSERT INTO t VALUES(?, ?)", [(i, f"\ud55c\uae00 {i}") for i in range(1, 400)])
                    connection.execute("COMMIT")
                    if connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                        self.skipTest("no WAL support on this file system")
                    connection.execute("PRAGMA wal_autocheckpoint=0")
                    connection.execute("DELETE FROM t")
                    connection.execute("INSERT INTO t VALUES(5, '\ud55c\uae00')")
                    wal = self.root / f"{encoding}.wal"
                    wal.write_bytes(Path(f"{self.path}-wal").read_bytes())
                header = sqlite_database_header_profile(self.path)
                for known in (header, None):
                    frames = parse_sqlite_wal_file(wal, max_frames=50, header_profile=known)["frames"]
                    cells = [f["page_profile"]["cell_profile"]["cells"] for f in frames if f["page_number"] == 2]
                    self.assertEqual(values_of(cells[-1][0]["record_profile"]), [None, "\ud55c\uae00"])
                deleted = sqlite_freelist_deleted_table_rows(self.path)
                self.assertTrue(deleted)
                for row in deleted:
                    self.assertEqual(values_of(row), [None, f"\ud55c\uae00 {row['rowid']}"])

    def test_old_and_cut_frames(self) -> None:
        page = b"\x0d" + b"\x00" * (PAGE - 1)
        current = struct.pack(">IIIIII", 2, 0, 0x11111111, 0x22222222, 0, 0)
        # WHY: in the WAL format a frame left from before the last checkpoint reset has other salt values.
        stale = struct.pack(">IIIIII", 3, 3, 0x11111110, 0x22222222, 0, 0)
        wal = self.root / "x-wal"
        wal.write_bytes(write_wal_header() + current + page + stale + page + current + page[:-1])
        parsed = parse_sqlite_wal_file(wal, max_frames=50)
        self.assertEqual(
            [(f["page_number"], f["is_commit_frame"], f["salt_matches_header"]) for f in parsed["frames"]],
            [(2, False, True), (3, True, False)],
        )
        self.assertEqual(parsed["estimated_frame_count"], 2)
        wal.write_bytes(write_wal_header()[:31])
        self.assertEqual(parse_sqlite_wal_file(wal, max_frames=5)["status"], "invalid-short-header")

    def test_frames_after_the_last_commit_are_not_applied(self) -> None:
        """4.4: a transaction ends at a commit frame; frames a cache spill wrote after the last one are valid by checksum
        but SQLite reads only the committed rows. A preview that stops early cannot tell yet."""
        with contextlib.closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            if connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                self.skipTest("no WAL support on this file system")
            connection.execute("PRAGMA wal_autocheckpoint=0")
            connection.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            connection.execute("PRAGMA cache_size=1")
            connection.execute("INSERT INTO t VALUES(1, 'committed')")
            connection.execute("BEGIN")
            for number in range(2, 200):
                connection.execute("INSERT INTO t VALUES(?, ?)", (number, "never committed " + "x" * 100))
            copy = self.root / "copy"
            copy.write_bytes(self.path.read_bytes())
            wal = self.root / "copy-wal"
            wal.write_bytes(Path(f"{self.path}-wal").read_bytes())
            connection.execute("ROLLBACK")
        frames = parse_sqlite_wal_file(wal, max_frames=500)["frames"]
        last_commit = max(frame["frame_index"] for frame in frames if frame["is_commit_frame"])
        self.assertGreater(len(frames), last_commit)
        self.assertTrue(all(frame["checksum_valid"] for frame in frames))
        self.assertEqual([frame["committed"] for frame in frames], [frame["frame_index"] <= last_commit for frame in frames])
        cut = parse_sqlite_wal_file(wal, max_frames=last_commit + 1)
        self.assertEqual([frame["committed"] for frame in cut["frames"]], [True] * last_commit + [None])
        with contextlib.closing(sqlite3.connect(copy)) as connection:
            self.assertEqual(connection.execute("SELECT id FROM t").fetchall(), [(1,)])


class TrustedRowMatchTests(unittest.TestCase):
    """A trusted export confirms a carved row only when table and content agree."""

    CANDIDATE: ClassVar[dict[str, object]] = {"table_name": "urls", "rowid": "77", "column_values": {"url": "https://a.test/", "visits": "3"}}

    def test_match_needs_the_same_table_and_content(self) -> None:
        for row, expected in (
            ({"table": "urls", "rowid": "77", "url": "https://a.test/", "visits": "9"}, True),
            ({"table": "URLs", "url": "https://a.test/", "visits": "3"}, True),
            ({"table": "downloads", "rowid": "77", "url": "https://a.test/", "visits": "3"}, False),
            ({"table": "urls", "rowid": "77", "url": "https://b.test/", "visits": "4"}, False),
            ({"table": "urls", "rowid": "78", "url": "https://b.test/", "visits": "3"}, False),
            ({"table": "urls", "rowid": "78", "url": "https://a.test/", "visits": "3"}, False),
            ({"table": "urls", "rowid": "", "url": "https://a.test/", "visits": "3"}, True),
            ({"table": "urls", "id": "5", "url": "https://a.test/", "visits": "3"}, True),
        ):
            with self.subTest(row=row):
                self.assertIs(sqlite_candidate_matches_trusted_row(self.CANDIDATE, row)["matched"], expected)

    def test_a_column_named_like_a_rowid_is_the_rowid_only_as_its_alias(self) -> None:
        for column, own, exported, expected in (("id", "77", "12", False), ("id", "12", "12", True), ("oid", "5", "5", True)):
            with self.subTest(column=column, own=own):
                candidate = {"table_name": "u", "rowid": "77", "column_values": {column: own, "a": "x", "b": "3"}}
                row = {"table": "u", column: exported, "a": "x", "b": "3"}
                self.assertIs(sqlite_candidate_matches_trusted_row(candidate, row)["matched"], expected)


if __name__ == "__main__":
    unittest.main()
