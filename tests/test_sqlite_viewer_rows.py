"""SQLite source viewer: the row a locator cites, literal filters, resumed searches and WAL headers.

Sources: https://www.sqlite.org/lang_createtable.html#rowid (rowid, WITHOUT ROWID),
https://www.sqlite.org/lang_expr.html#like (LIKE wildcards), https://www.sqlite.org/fileformat2.html#walformat.
The ``sqlite3`` library itself writes every database and WAL.
"""

from __future__ import annotations

import sqlite3
import struct
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

try:
    from fastapi import HTTPException

    from rapidtriage.api.app.runops import (
        build_source_search,
        encode_source_search_resume_token,
    )
    from rapidtriage.api.app.runops.resume_tokens import (
        decode_source_search_resume_token,
    )
    from rapidtriage.api.app.runops.text_scan import (
        search_plain_text_file,
        search_text_content,
    )
    from rapidtriage.api.app.sqlite import (
        build_sqlite_preview,
        build_sqlite_table_page,
        search_sqlite_file,
        sqlite_wal_sidecar_info,
        viewer_snapshot,
    )
    from rapidtriage.api.app.sqlite import preview as sqlite_preview
    from rapidtriage.core.source_reader.search import (
        search_preview_text,
        search_sqlite_source,
    )
    from rapidtriage.core.sqlite_wal.wal_frames import parse_sqlite_wal_file

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

# WHY: FIPS 180-4 example: SHA-256("abc") starts with these 8 bytes.
ABC_SHA256_PREFIX = "ba7816bf8f01cfea"


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for the SQLite viewer")
class _DatabaseCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "증거.db"

    def create(self, script: str, table: str = "", rows: list[tuple] | None = None) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executescript(script)
            if rows:
                marks = ",".join("?" * len(rows[0]))
                connection.executemany(f"INSERT INTO {table} VALUES ({marks})", rows)
            connection.commit()

    def page(self, table: str, **changes: object) -> dict:
        request = {"offset": 0, "limit": 50, "where_column": None, "where_contains": None, "order_by": None, "descending": False}
        return build_sqlite_table_page(run_id="r", source_path=self.path, table=table, **{**request, **changes})

    def search(self, *keywords: str, **changes: object) -> tuple[list[dict], bool, dict]:
        return search_sqlite_file(self.path, list(keywords), **{"limit": 50, "context": 10, **changes})


class TablePageTests(_DatabaseCase):
    def test_page_rows_name_the_rowid_of_the_original_row(self) -> None:
        """Deleted rows leave gaps: position 3 of the table is not rowid 3, and a filter or order moves positions only."""
        self.create("CREATE TABLE t (v TEXT)")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executemany("INSERT INTO t(rowid, v) VALUES (?, ?)", [(2, "b"), (5, "a"), (9, "keep c"), (2**62, "keep d")])
            connection.commit()

        def rows(**changes: object) -> list[tuple]:
            page = self.page("t", **changes)
            for row in page["rows"]:
                locator = row["source_viewer_locator"]
                self.assertEqual((locator["rowid"], locator["row_number"]), (row["rowid"], row["row_number"]))
            return [(row["row_number"], row["rowid"], row["values"]["v"]) for row in page["rows"]]

        self.assertEqual(rows(offset=1, limit=2), [(2, 5, "a"), (3, 9, "keep c")])
        self.assertEqual(rows(where_column="v", where_contains="keep"), [(1, 9, "keep c"), (2, 2**62, "keep d")])
        self.assertEqual(rows(order_by="v", descending=True, limit=2), [(1, 2**62, "keep d"), (2, 9, "keep c")])

    def test_paging_reaches_every_row_once(self) -> None:
        self.create("CREATE TABLE t (v INTEGER)", "t", [(n,) for n in range(7)])
        seen: list[int] = []
        offset: int | None = 0
        while offset is not None:
            page = self.page("t", offset=offset, limit=3)
            seen += [row["values"]["v"] for row in page["rows"]]
            self.assertEqual(page["pagination"]["total"], 7)
            offset = page["pagination"]["next_offset"]
        self.assertEqual(seen, list(range(7)))

    def test_without_rowid_rows_are_cited_by_their_key_in_key_order(self) -> None:
        self.create(
            "CREATE TABLE k (note TEXT, minor INTEGER, major TEXT, PRIMARY KEY (major, minor)) WITHOUT ROWID",
            "k", [("second", 2, "x"), ("first", 1, "x")],
        )
        page = self.page("k")
        self.assertEqual(page["primary_key_columns"], ["major", "minor"])
        self.assertEqual(
            [(row["rowid"], row["primary_key_values"], row["values"]["note"]) for row in page["rows"]],
            [("", {"major": "x", "minor": 1}, "first"), ("", {"major": "x", "minor": 2}, "second")],
        )

    def test_filter_text_and_identifiers_are_literal(self) -> None:
        """``%``, ``_`` and ``\\`` are LIKE wildcards or the escape; quotes in evidence names are data, not SQL."""
        table = 'we"ird; --'
        self.create('CREATE TABLE "we""ird; --" ("co""l \'x" TEXT)', '"we""ird; --"',
                    [("100%",), ("100 pct",), ("a_b",), ("axb",), ("C:\\Users",), ("C:Users",)])
        column = "co\"l 'x"
        for needle, expected in (("0%", ["100%"]), ("a_b", ["a_b"]), ("C:\\U", ["C:\\Users"]), ("PCT", ["100 pct"])):
            with self.subTest(needle):
                page = self.page(table, where_column=column, where_contains=needle)
                self.assertEqual([row["values"][column] for row in page["rows"]], expected)
                self.assertEqual(page["pagination"]["total"], len(expected))

    def test_request_cannot_name_sql_or_drop_half_a_filter(self) -> None:
        self.create("CREATE TABLE t (v TEXT)", "t", [("a",)])
        for changes, status in (
            ({"where_column": 'v" OR 1=1 --', "where_contains": "x"}, 400),
            ({"where_column": "v"}, 400),
            ({"where_contains": "x"}, 400),
            ({"order_by": "v; DROP TABLE t"}, 400),
        ):
            with self.subTest(changes), self.assertRaises(HTTPException) as raised:
                self.page("t", **changes)
            self.assertEqual(raised.exception.status_code, status)
        with self.assertRaises(HTTPException) as raised:
            self.page("sqlite_master")
        self.assertEqual(raised.exception.status_code, 404)

    def test_values_are_shown_by_type_and_a_changed_cell_changes_the_row_hash(self) -> None:
        self.create("CREATE TABLE t (b BLOB, long TEXT, n)", "t", [(b"abc", "가" * 241, None), (b"", "가" * 240, -2.5)])
        page = self.page("t")
        first, second = (row["values"] for row in page["rows"])
        self.assertEqual(first["b"], f"<blob 3 bytes sha256={ABC_SHA256_PREFIX}>")
        self.assertEqual((first["long"], first["n"]), ("가" * 240 + "...[truncated]", None))
        self.assertEqual((second["long"], second["n"]), ("가" * 240, -2.5))
        before = [row["row_hash"] for row in page["sqlite_table_page_manifest"]["rows"]]
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("UPDATE t SET n = -2.25 WHERE rowid = 2")
            connection.commit()
        after = [row["row_hash"] for row in self.page("t")["sqlite_table_page_manifest"]["rows"]]
        self.assertEqual((before[0] == after[0], before[1] == after[1]), (True, False))


class KeywordSearchTests(_DatabaseCase):
    def test_hit_names_table_column_rowid_and_offset(self) -> None:
        self.create("CREATE TABLE a (n INTEGER, v TEXT); CREATE TABLE msg (id INTEGER PRIMARY KEY, title TEXT, body TEXT)")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executemany("INSERT INTO msg VALUES (?, ?, ?)", [(10, "x", None), (40, "subject", "보낸 NEEDLE 파일")])
            connection.commit()
        matches, truncated, state = self.search("needle")
        self.assertEqual(
            [(m["table"], m["column"], m["row_number"], m["rowid"], m["primary_key_values"], m["offset"]) for m in matches],
            [("msg", "body", 2, 40, {"id": 40}, 3)],
        )
        self.assertIn("NEEDLE", matches[0]["snippet"])
        self.assertEqual((truncated, state["sqlite_scanned_row_count"]), (False, 2))

    def test_offsets_count_the_characters_of_the_text_itself(self) -> None:
        """``İ`` is the one character whose lower case is two characters; an offset cites the text, not its lower case."""
        self.assertEqual([code for code in range(0x110000) if len(chr(code).lower()) != 1], [0x130])
        text = "İ" * 20 + "x\n" + "İ" * 5 + "Needle İ needle"
        cell_offsets, line_offsets = [27, 36], [5, 14]
        self.assertEqual([text[offset:offset + 6].lower() for offset in cell_offsets], ["needle"] * 2)
        self.create("CREATE TABLE t (a TEXT)", "t", [(text,)])
        cell, _, _ = self.search("needle", context=0)
        self.assertEqual([(m["offset"], m["snippet"]) for m in cell], [(cell_offsets[0], "...Needle...")])
        for name, matches in (
            ("document text", search_text_content(text, ["needle"], limit=9, context=1)),
            ("source-search command", search_preview_text(text, ["needle"], relative_path="n.txt", limit=9, context=1)),
        ):
            with self.subTest(name):
                self.assertEqual([(m["line"], m["offset"]) for m in matches], [(2, offset) for offset in cell_offsets])
                self.assertEqual([m["snippet"].strip(". ") for m in matches], ["İNeedle", "needle"])
        plain = self.path.with_name("n.txt")
        plain.write_text(text, encoding="utf-8", newline="")
        matches, _ = search_plain_text_file(plain, ["needle"], limit=9, context=0)
        self.assertEqual([(m["line"], m["offset"], m["snippet"].strip(".")) for m in matches],
                         [(2, line_offsets[0], "Needle"), (2, line_offsets[1], "needle")])

    def test_a_view_that_cannot_be_read_does_not_hide_the_other_tables(self) -> None:
        """https://www.sqlite.org/lang_with.html: a recursive view without a stop never ends; a view of a dropped table fails."""
        endless = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT x FROM n WHERE x < 0"
        self.create(
            "CREATE TABLE a_notes (body TEXT); INSERT INTO a_notes VALUES ('first'); CREATE TABLE gone (x);"
            f"CREATE VIEW b_broken AS SELECT x FROM gone; CREATE VIEW c_endless AS {endless};"
            "CREATE TABLE z_notes (body TEXT); INSERT INTO z_notes VALUES ('last'); DROP TABLE gone",
        )
        for request_seconds in (15.0, 0.2):
            with (
                self.subTest(request_seconds=request_seconds),
                mock.patch.object(viewer_snapshot, "SQLITE_VIEWER_BUDGET_SECONDS", request_seconds),
                mock.patch.object(sqlite_preview, "SQLITE_VIEWER_ROWS_SECONDS", 0.3),
            ):
                result = build_sqlite_preview(self.path)
                self.assertEqual(result["preview_type"], "sqlite")
                tables = {table["name"]: table for table in result["sqlite"]["tables"]}
                self.assertEqual(
                    [(name, table["rows_status"], table["row_count"]) for name, table in tables.items()][:3],
                    [("a_notes", "read", 1), ("b_broken", "error", None), ("c_endless", "time-budget-exceeded", None)],
                )
                self.assertIn("gone", tables["b_broken"]["rows_error"])
                self.assertIn("CREATE VIEW", tables["b_broken"]["schema_sql"])
                self.assertEqual([row["values"] for row in tables["z_notes"]["rows"]], [{"body": "last"}])
                recorded = result["sqlite"]["sqlite_preview_manifest"]["tables"]
                self.assertEqual([table.get("rows_status") for table in recorded], [None, "error", "time-budget-exceeded", None])

    def test_every_column_with_text_affinity_is_searched(self) -> None:
        """https://www.sqlite.org/datatype3.html 3.1: CHAR, CLOB or TEXT anywhere in the type; Chromium's urls.url is LONGVARCHAR."""
        types = ("LONGVARCHAR", "VARCHAR(255)", "nvarchar(20)", "CHARACTER(20)", "TINYTEXT", "CLOB", "TEXT NOT NULL", "")
        columns = [f"c{index}" for index in range(len(types))]
        self.create(f"CREATE TABLE u (n INTEGER, {', '.join(f'{c} {t}' for c, t in zip(columns, types))})", "u", [(1, *["needle"] * len(types))])
        matches, truncated, state = self.search("needle")
        self.assertEqual([m["column"] for m in matches], columns)
        self.assertEqual((truncated, state["sqlite_full_cursor_scan"]), (False, True))
        self.assertEqual({m["column"] for m in search_sqlite_source(self.path, ["needle"], relative_path="u.db", limit=50, context=10)[0]}, set(columns))
        preview = build_sqlite_preview(self.path)["sqlite"]
        self.assertEqual(preview["table_profiles"][0]["text_columns"], columns)
        self.assertEqual(preview["large_sqlite_fts_optimization"]["searchable_text_column_count"], len(columns))

    def test_text_is_found_in_a_column_of_any_declared_type(self) -> None:
        """https://www.sqlite.org/datatype3.html 3: any column can store any type; only the value's storage class counts."""
        types = ("INTEGER", "BLOB", "STRING", "DATETIME", "REAL", "JSON", "BOOLEAN")
        columns = [f"c{index}" for index in range(len(types))]
        typed = ", ".join(f"{c} {t}" for c, t in zip(columns, types))
        self.create(
            f"CREATE TABLE typed ({typed}); CREATE TABLE mixed (note TEXT, {typed}); CREATE TABLE numbers (n INTEGER, b BLOB);"
            "CREATE TABLE keyed (id INTEGER PRIMARY KEY, k BLOB)",
        )
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(f"INSERT INTO typed VALUES ({','.join('?' * len(types))})", [None] * len(types))
            connection.execute(f"INSERT INTO typed VALUES ({','.join('?' * len(types))})", ["needle"] * len(types))
            connection.execute(f"INSERT INTO mixed VALUES (?{',?' * len(types)})", ["x", *["a needle"] * len(types)])
            connection.executemany("INSERT INTO numbers VALUES (?, ?)", [(4711, b"needle 4711")] * 5)
            connection.execute("INSERT INTO keyed VALUES (8, 'needle')")
            connection.commit()
        matches, truncated, state = self.search("needle", "4711")
        expected = [("keyed", "k", 1)] + [("mixed", c, 1) for c in columns] + [("typed", c, 2) for c in columns]
        self.assertEqual([(m["table"], m["column"], m["row_number"]) for m in matches], expected)
        self.assertEqual((matches[0]["rowid"], matches[0]["primary_key_values"]), (8, {"id": 8}))
        self.assertEqual((truncated, state["sqlite_full_cursor_scan"]), (False, True))
        found, _ = search_sqlite_source(self.path, ["needle", "4711"], relative_path="t.db", limit=50, context=10)
        self.assertEqual([(m["table"], m["column"]) for m in found], [(table, column) for table, column, _ in expected])

    def test_tables_of_numbers_use_no_part_of_the_row_limit(self) -> None:
        self.create("CREATE TABLE a (n INTEGER); CREATE TABLE b (v TEXT)", "a", [(n,) for n in range(50)])
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO b VALUES ('needle')")
            connection.commit()
        matches, truncated, _ = self.search("needle", row_scan_limit=3)
        self.assertEqual(([m["line"] for m in matches], truncated), (["b:1"], False))
        found, _ = search_sqlite_source(self.path, ["needle"], relative_path="t.db", limit=9, context=10, row_scan_limit=3)
        self.assertEqual([m["table"] for m in found], ["b"])

    def test_source_search_says_when_rows_were_left_unread(self) -> None:
        self.create("CREATE TABLE a (n INTEGER); CREATE TABLE b (v TEXT)", "a", [(n,) for n in range(5)] + [("needle",)])
        for limit, lines, truncated in ((6, ["a"], True), (5, [], True), (100, ["a"], False)):
            with self.subTest(row_scan_limit=limit):
                found, summary = search_sqlite_source(self.path, ["needle"], relative_path="t.db", limit=9, context=0, row_scan_limit=limit)
                self.assertEqual(([m["table"] for m in found], summary["sqlite_scan_truncated"]), (lines, truncated))
        self.create("DROP TABLE a; INSERT INTO b VALUES ('x'), ('y'), ('needle')")
        for limit, count, truncated in ((3, 1, False), (2, 0, True)):
            with self.subTest(text_rows=limit):
                found, summary = search_sqlite_source(self.path, ["needle"], relative_path="t.db", limit=9, context=0, row_scan_limit=limit)
                self.assertEqual((len(found), summary["sqlite_scan_truncated"]), (count, truncated))

    def test_text_behind_the_row_limit_of_a_number_table_is_reached_by_resuming(self) -> None:
        self.create("CREATE TABLE a (n INTEGER)", "a", [(n,) for n in range(9)] + [("needle",)])
        self.assertEqual(self.drain(row_scan_limit=4), [("a:10", "n")])

    def test_a_text_value_that_is_not_utf8_does_not_end_the_search(self) -> None:
        self.create("CREATE TABLE a (v TEXT, n INTEGER); INSERT INTO a VALUES (CAST(x'ff41' AS TEXT), CAST(x'fe' AS TEXT)); INSERT INTO a VALUES ('needle', 1)")
        self.assertEqual([m["line"] for m in self.search("needle")[0]], ["a:2"])
        self.assertEqual(len(search_sqlite_source(self.path, ["needle"], relative_path="t.db", limit=9, context=10)[0]), 1)

    def test_a_very_wide_number_table_is_searched(self) -> None:
        self.create(f"CREATE TABLE w ({','.join(f'c{i} INTEGER' for i in range(1500))})", "w", None)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO w (c1499) VALUES ('needle')")
            connection.commit()
        self.assertEqual([m["column"] for m in self.search("needle")[0]], ["c1499"])

    def test_a_column_behind_the_preview_width_is_searched(self) -> None:
        self.create(f"CREATE TABLE w ({','.join(f'c{i} TEXT' for i in range(40))})", "w", [("",) * 39 + ("needle",)])
        matches, truncated, _ = self.search("needle")
        self.assertEqual(([m["column"] for m in matches], truncated), (["c39"], False))

    def test_resumed_search_neither_loses_nor_repeats_rows(self) -> None:
        """Both stops (row-scan limit, result limit) continue at the next unread row, across tables."""
        self.create("CREATE TABLE a (v TEXT); CREATE TABLE b (v TEXT)")
        with closing(sqlite3.connect(self.path)) as connection:
            for table, count in (("a", 5), ("b", 3)):
                connection.executemany(f"INSERT INTO {table} VALUES (?)", [(f"needle {n}",) for n in range(count)])
            connection.execute("DELETE FROM a WHERE rowid = 2")
            connection.commit()
        every = [f"a:{n}" for n in range(1, 5)] + [f"b:{n}" for n in range(1, 4)]
        lines: list[str] = []
        state = None
        for _ in range(len(every)):
            matches, truncated, found = self.search("needle", limit=2, resume_state=state)
            lines += [match["line"] for match in matches]
            state = found["sqlite_resume_state"]
            if state is None:
                break
            self.assertTrue(truncated)
            self.assertFalse(found["sqlite_full_cursor_scan"])
        self.assertEqual((lines, state), (every, None))

        self.create("DROP TABLE b")
        matches, truncated, found = self.search("needle", row_scan_limit=3)
        self.assertEqual((len(matches), truncated, found["sqlite_truncated_tables"]), (3, True, ["a"]))
        rest, truncated, _ = self.search("needle", row_scan_limit=3, resume_state=found["sqlite_resume_state"])
        self.assertEqual(([m["line"] for m in rest], truncated), (["a:4"], False))
        self.assertEqual([m["rowid"] for m in rest], [5])

    def drain(self, **changes: object) -> list[tuple[str, str]]:
        """``(line, column)`` of every hit, following the resume state to the end."""
        hits: list[tuple[str, str]] = []
        state = None
        for _ in range(100):
            matches, truncated, found = self.search("needle", resume_state=state, **changes)
            hits += [(match["line"], match["column"]) for match in matches]
            state = found["sqlite_resume_state"]
            self.assertTrue(found["sqlite_resume_consumed"])
            self.assertEqual(truncated, state is not None)
            if state is None:
                return hits
        raise AssertionError("the search never ends")

    def test_resume_reaches_every_row_of_every_cut_table_once(self) -> None:
        """Tables of 5, 1, 0, 7 and 2 rows with two hits a row: any mix of row and result limits returns each hit once."""
        counts = {"a": 5, "b": 1, "c": 0, "d": 7, "e": 2}
        self.create("".join(f"CREATE TABLE {name} (v TEXT, n INTEGER, w TEXT);" for name in counts))
        with closing(sqlite3.connect(self.path)) as connection:
            for name, count in counts.items():
                connection.executemany(f"INSERT INTO {name} VALUES ('needle', 1, 'a needle')", [()] * count)
            connection.commit()
        every = sorted((f"{name}:{row}", column) for name, count in counts.items() for row in range(1, count + 1) for column in "vw")
        for row_scan_limit in (None, 1, 2, 3, 50):
            for limit in (1, 2, 3, 5, 50):
                with self.subTest(row_scan_limit=row_scan_limit, limit=limit):
                    self.assertEqual(sorted(self.drain(row_scan_limit=row_scan_limit, limit=limit)), every)

    def test_resume_token_carries_every_open_table_and_an_old_one_is_refused(self) -> None:
        self.create("CREATE TABLE a (v TEXT, w TEXT); CREATE TABLE b (v TEXT, w TEXT)", "a", [("needle", "needle")] * 3)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executemany("INSERT INTO b VALUES (?, ?)", [("needle", "needle")] * 3)
            connection.commit()
        token = None
        hits: list[tuple[str, str]] = []
        for _ in range(20):
            found = build_source_search(self.path, ["needle"], limit=3, sqlite_row_scan_limit=2, sqlite_resume_token=token)
            hits += [(match["line"], match["column"]) for match in found["matches"]]
            token = found["summary"].get("sqlite_resume_token")
            if token is None:
                break
        self.assertEqual(sorted(hits), [(f"{table}:{row}", column) for table in "ab" for row in (1, 2, 3) for column in "vw"])

        old = encode_source_search_resume_token(
            source_path=self.path, keywords=["needle"], state={"table": "b", "next_row_number": 3, "reason": "sqlite-row-scan-limit"}
        )
        with self.assertRaises(HTTPException) as raised:
            build_source_search(self.path, ["needle"], sqlite_resume_token=old)
        self.assertEqual(raised.exception.status_code, 400)
        self.assertIn("검색을 처음부터 다시 실행하세요", raised.exception.detail)

    def test_row_limit_keeps_the_last_sqlite_key_of_each_pending_table(self) -> None:
        self.create("".join(
            f"CREATE TABLE {name} (rowid TEXT, v TEXT);"
            f"INSERT INTO {name} (_rowid_, rowid, v) VALUES ({first}, 'label', 'needle'), (47, 'label', 'needle');"
            for name, first in (("a", -8), ("b", 0))
        ))
        first = build_source_search(self.path, ["needle"], sqlite_row_scan_limit=1)
        token = first["summary"]["sqlite_resume_token"]
        state = decode_source_search_resume_token(token, source_path=self.path, keywords=["needle"])
        points = [state, *state["pending_tables"]]
        self.assertEqual({p["table"]: p["rowid"] for p in points}, {"a": -8, "b": 0})
        rest = build_source_search(self.path, ["needle"], sqlite_row_scan_limit=1, sqlite_resume_token=token)
        self.assertEqual([(m["line"], m["rowid"]) for m in rest["matches"]], [("a:2", 47), ("b:2", 47)])
        self.assertFalse(rest["truncated"])

    def test_resume_point_of_a_table_that_is_gone_is_not_a_clean_empty_result(self) -> None:
        self.create("CREATE TABLE a (v TEXT)", "a", [("needle",)])
        matches, _, state = self.search("needle", resume_state={"table": "gone", "next_row_number": 4})
        self.assertEqual((matches, state["sqlite_resume_consumed"], state["sqlite_scanned_table_count"]), ([], False, 0))


class WalSidecarTests(_DatabaseCase):
    def test_header_and_frame_count_of_a_real_wal(self) -> None:
        """WAL file: 32-byte big-endian header, then frames of 24 bytes + one page."""
        for page_size in (512, 4096, 65536):
            with self.subTest(page_size), tempfile.TemporaryDirectory() as temp:
                database = Path(temp) / "live.db"
                with closing(sqlite3.connect(database)) as connection:
                    connection.execute(f"PRAGMA page_size = {page_size}")
                    connection.execute("PRAGMA journal_mode = WAL")
                    connection.execute("CREATE TABLE t (v)")
                    connection.execute(f"INSERT INTO t VALUES (zeroblob({min(page_size, 4096) * 200}))")
                    connection.commit()
                    frames = connection.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()[1]
                    wal = Path(f"{database}-wal")
                    salts = struct.unpack(">2I", wal.read_bytes()[16:24])
                    header = sqlite_wal_sidecar_info(wal)["header"]
                self.assertEqual(
                    (header["status"], header["version"], header["page_size"], header["estimated_frame_count"]),
                    ("parsed", 3007000, page_size, frames),
                )
                self.assertEqual((header["salt1"], header["salt2"]), salts)

    def test_magic_names_the_byte_order_the_checksum_was_computed_in(self) -> None:
        """Format section 4.2: the header checksum over its first 24 bytes verifies in the named order only."""

        def checksum(words: tuple[int, ...]) -> tuple[int, int]:
            first = second = 0
            for even, odd in zip(words[::2], words[1::2]):
                first = (first + even + second) & 0xFFFFFFFF
                second = (second + odd + first) & 0xFFFFFFFF
            return first, second

        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("CREATE TABLE t (v)")
            connection.commit()
            wal = Path(f"{self.path}-wal")
            real = wal.read_bytes()
        orders = {"little-endian": "<6I", "big-endian": ">6I"}
        stored = struct.unpack(">2I", real[24:32])
        (actual,) = [name for name, words in orders.items() if checksum(struct.unpack(words, real[:24])) == stored]
        for name, words in orders.items():
            # WHY: this SQLite build writes one byte order; the other header is the same bytes with its magic and checksum.
            start = struct.pack(">I", {"little-endian": 0x377F0682, "big-endian": 0x377F0683}[name]) + real[4:24]
            header = start + struct.pack(">2I", *checksum(struct.unpack(words, start)))
            self.assertEqual(header == real[:32], name == actual)
            wal = self.path.with_name(f"{name}.db-wal")
            wal.write_bytes(header + real[32:])
            with self.subTest(name):
                self.assertEqual(sqlite_wal_sidecar_info(wal)["header"]["endian"], name)
                self.assertEqual(parse_sqlite_wal_file(wal, max_frames=1)["header"]["endianness"], name)

    def test_cut_or_foreign_header_is_not_reported_as_parsed(self) -> None:
        wal = self.path.with_name("x.db-wal")
        wal.write_bytes(struct.pack(">I", 0x377F0682) + bytes(27))
        self.assertEqual(sqlite_wal_sidecar_info(wal)["header"], {"status": "invalid-short-header", "bytes_read": 31})
        wal.write_bytes(bytes.fromhex("82067f37") + bytes(28))
        self.assertEqual(sqlite_wal_sidecar_info(wal)["header"]["status"], "unknown-magic")


if __name__ == "__main__":
    unittest.main()
