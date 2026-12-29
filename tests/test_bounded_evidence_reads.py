"""Readers that need a sample, a header or one row at a time do not load the whole evidence file."""

from __future__ import annotations

import json
import random
import sqlite3
import tempfile
import tracemalloc
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.browser.ai_storage import (
    extract_ai_conversation_candidates,
)
from rapidtriage.artifacts.windows.eventlog import exports, json_export_stream
from rapidtriage.core.source_reader.values import is_probably_binary
from rapidtriage.core.sqlite_wal import sqlite_freelist_deleted_table_rows
from rapidtriage.core.sqlite_wal.schema import sqlite_database_header_profile
from tests.test_rapidtriage_sqlite_deleted_records import build_synthetic_history_db

MIB = 1024 * 1024


def peak_bytes(call: Callable[[], object]) -> int:
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def decodes(data: bytearray, encoding: str) -> bool:
    try:
        data.decode(encoding)
    except UnicodeDecodeError:
        return False
    return True


def whole_file_rows(path: Path, stats: dict[str, object]) -> list[tuple[int | None, object]]:
    """The reader's contract: the rows and errors of parsing the file's whole text at once."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeError as exc:
        exports.record_export_read_error(stats, exc)
        return []
    rows: list[tuple[int | None, object]] = []
    if path.suffix == ".jsonl":
        for number, line in enumerate(text.split("\n"), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line.strip())
            except json.JSONDecodeError as exc:
                exports.record_export_row_failure(stats, {"line": number, "error": f"JSONDecodeError: {exc.msg}"})
                continue
            if isinstance(row, dict):
                rows.append((number, row))
            else:
                exports.record_export_row_failure(stats, {"line": number, "error": "not a JSON object"})
        return rows
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        exports.record_export_read_error(stats, exc)
        return []
    elements = payload if isinstance(payload, list) else []
    if isinstance(payload, dict):
        elements = payload.get("events") or payload.get("Events") or payload.get("records") or payload.get("Rows")
        if isinstance(elements, dict):
            elements = [elements]
        elif not isinstance(elements, list):
            elements = [payload]
    for element, row in enumerate(elements):
        if isinstance(row, dict):
            rows.append((None, row))
        else:
            exports.record_export_row_failure(stats, {"element": element, "error": "not a JSON object"})
    return rows


class EventExportStreamTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.folder = Path(self._tmp.name)

    def assert_same(self, name: str, data: bytes) -> None:
        path = self.folder / name
        path.write_bytes(data)
        expected_stats: dict[str, object] = {}
        expected = whole_file_rows(path, expected_stats)
        for window in (1, 7, 64):
            stats: dict[str, object] = {}
            with (
                self.subTest(name=name, window=window, data=data[:80]),
                mock.patch.object(json_export_stream, "WINDOW_CHARS", window),
                mock.patch.object(exports, "JSON_WHOLE_READ_BYTES", 0),
            ):
                self.assertEqual(list(exports.iter_json_rows(path, stats)), expected)
                self.assertEqual(stats, expected_stats)

    def test_documents_read_like_a_whole_file_parse(self) -> None:
        event = '{"EventID": 4624, "Message": "로그온 \\"a\\" ]},", "n": [-1.5e+3, 12, true, null]}'
        for text in (
            f"[{event}, {event} , 7, \"x\", {event}]",
            f'{{"meta": {{"events": []}}, "events": [{event}, 3]}}',
            f'{{"events": [], "Events": null, "records": [{event}], "Rows": [{event}, {event}]}}',
            f'{{"Rows": [{event}], "events": [{event}, {event}]}}',
            f'{{"events": [{event}], "events": []}}',
            f'{{"events": [{event}], "events": [{event}, {event}]}}',
            f'{{"events": {event}}}',
            '{"events": "ab"}',
            event, "[]", "{}", "12", '"text"', "null", "",
            f"[{event}", f"[{event},]", f"[{event} {event}]", f"[{event}] x", f'{{"events": [{event}], }}', '{"a" 1}',
            "[1.5, -0, 1e5, 10.25]", "[1.]", "[01]", "[NaN, -Infinity]",
        ):
            self.assert_same("events.json", text.encode())
            self.assert_same("events.json", b"\xef\xbb\xbf" + text.encode())

    def test_lines_read_like_a_whole_file_parse(self) -> None:
        row = '{"EventID": 1, "Message": "한글"}'.encode()
        for data in (
            row + b"\n\n" + row, row + b"\r\n" + row + b"\r" + row + b"\r\n", b"broken{\n" + row + b"\n[1]\n",
            b"\xef\xbb\xbf" + row + b"\n", b"", b"\n", row + "\u2028".encode() + row,
        ):
            self.assert_same("events.jsonl", data)

    def test_a_single_event_object_under_events_is_one_row(self) -> None:
        path = self.folder / "one.json"
        path.write_text('{"events": {"EventID": 4624, "Channel": "Security"}}', encoding="utf-8")
        stats: dict[str, object] = {}
        self.assertEqual(list(exports.iter_json_rows(path, stats)), [(None, {"EventID": 4624, "Channel": "Security"})])
        self.assertEqual(stats, {})

    def test_undecodable_files_give_the_whole_file_error(self) -> None:
        rng = random.Random(11)
        text = ('{"EventID": 1, "Message": "한글 로그"}\n' * 4).encode()
        for _ in range(120):
            data = bytearray(text)
            data[rng.randrange(len(data))] = rng.randrange(256)
            if rng.random() < 0.3:
                del data[rng.randrange(len(data)) :]
            if rng.random() < 0.3:
                data[:0] = b"\xef\xbb\xbf"
            if not decodes(data, "utf-8") and decodes(data, "cp949"):
                # WHY: the damaged byte makes this evidence a whole file in the Korean encoding, which is read as such.
                continue
            self.assert_same("events.jsonl", bytes(data))
            self.assert_same("events.json", bytes(data))

    def test_large_exports_are_not_held_in_memory(self) -> None:
        row = json.dumps({"EventID": 4624, "Channel": "Security", "Message": "x" * 1000})
        count = 12_000
        lines = self.folder / "events.jsonl"
        lines.write_text("\n".join([row] * count), encoding="utf-8")
        array = self.folder / "events.json"
        array.write_text('{"events": [' + ",".join([row] * count) + "]}", encoding="utf-8")
        for path in (lines, array):
            with self.subTest(path=path.name):
                self.assertGreater(path.stat().st_size, 12 * MIB)
                rows = 0

                def consume(source: Path = path) -> None:
                    nonlocal rows
                    rows = sum(1 for _ in exports.iter_json_rows(source, {}))

                self.assertLess(peak_bytes(consume), 6 * MIB)
                self.assertEqual(rows, count)


class SampleReadTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.folder = Path(self._tmp.name)

    def test_binary_check_and_ai_storage_read_only_their_limit(self) -> None:
        big = self.folder / "big.txt"
        big.write_bytes(b"plain text " * (MIB // 2))
        self.assertLess(peak_bytes(lambda: self.assertFalse(is_probably_binary(big))), MIB)
        storage = self.folder / "Local Storage" / "leveldb"
        storage.mkdir(parents=True)
        head = b'https://chatgpt.com {"role":"user","content":"please summarise the invoice"} '
        (storage / "000003.log").write_bytes(head + b"\x00" * (24 * MIB))
        rows: list[dict[str, object]] = []
        with mock.patch("rapidtriage.artifacts.windows.browser.ai_storage.MAX_AI_STORAGE_FILE_BYTES", MIB):
            self.assertLess(peak_bytes(lambda: rows.extend(extract_ai_conversation_candidates(self.folder))), 12 * MIB)
        self.assertEqual([row["text"] for row in rows], ["please summarise the invoice"])

    def test_deleted_rows_of_a_large_database_come_from_its_free_pages_only(self) -> None:
        database = self.folder / "History"
        build_synthetic_history_db(database)
        small = sqlite_freelist_deleted_table_rows(database)
        connection = sqlite3.connect(database)
        try:
            pages = connection.execute("PRAGMA freelist_count").fetchone()[0]
            connection.execute("CREATE TABLE padding (body BLOB)")
        finally:
            connection.close()
        self.assertGreater(pages, 0)
        with database.open("r+b") as handle:
            handle.seek(0, 2)
            handle.truncate(handle.tell() + 24 * MIB)
        rows: list[dict[str, object]] = []
        peak = peak_bytes(lambda: rows.extend(sqlite_freelist_deleted_table_rows(database)))
        self.assertTrue(small)
        self.assertTrue(rows)
        self.assertLess(peak, 4 * MIB)
        self.assertLess(peak_bytes(lambda: sqlite_database_header_profile(database)), MIB)


if __name__ == "__main__":
    unittest.main()
