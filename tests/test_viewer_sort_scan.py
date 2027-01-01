"""Differential tests for the native JSONL sort scan, using the slice d mutations."""

from __future__ import annotations

import json
import logging
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app import artifact_sort
from rapidtriage.core.native_accel import extension
from rapidtriage.core.native_engines import warn_fallback_notice

# The fixed seed and time/number/object/text mutations come from the slice d
# prototype's fuzz_rowscan.py. The base rows and profiles below are synthetic.
TIMES = (
    "2024-01-01T00:00:00.1234567+05:30", "2024-01-01T00:00:00,5Z", "2024-01-01T00:00Z", "2024-01-01",
    "20240101T000000Z", "2024-01-01T00:00:00.123+0900", "2024-01-01t00:00:00z", " 2024-01-01T00:00:00Z ",
    "0001-01-01T00:00:00Z", "9999-12-31T23:59:59.9999999Z", "2024-01-01T23:59:60Z", "2024-13-01T00:00:00Z",
    "2024-01-01T00:00:00.12345678Z", "2024-01-01T00:00:00-00:00", "2024-01-01T00:00:00+24:00",
    "1600-12-31T23:59:59Z", "2024-02-29T12:00:00", "2023-02-29T12:00:00", "2024-01-01T00:00:00.Z",
    "2024-01-01 00:00:00.000001", "2024-W01-1", "2024-001", "", "\t", "2024-01-01T00:00:00Z\u00a0",
    "٢٠٢٤-01-01T00:00:00Z", "2024-01-01T00:00:00+09:00:30", "2024-01-01T00:00:00.000000000000Z",
)
NUMBERS = (
    "123456789012345678901234567890", "-9223372036854775808", "9223372036854775807", "9223372036854775808",
    "1e400", "-1e400", "-0", "0.0", "-0.0", "1E5", "1.0e-7", "4.9e-324", "1.7976931348623157e308", "true",
    "false", "null", '"0x7FFFFFFFFFFFFFFF"', '"0x8000000000000000"', '"-0x10"', '" 12 "', '"1_000"', '"+5"',
    '"1e999"', '"nan"', '"inf"', '"\u0661\u0662"', '"12abc"', '"0b101"', '"1."', '".5"', '"1e"', '"00012"',
)


def mutate_object(row: dict[str, object], rng: random.Random, containers: bool) -> None:
    details = row.get("details")
    choice = rng.randrange(14)
    if not isinstance(details, dict):
        return
    if choice == 0:
        details["timestamp"] = rng.choice(TIMES)
        if rng.random() < 0.5:
            details.pop("timestamp_100ns", None)
    elif choice == 1:
        details.pop("timestamp", None)
        details.pop("timestamp_100ns", None)
        name = rng.choice(("time_created", "event_time", "created_at", "modified_at", "last_written_at"))
        details[name] = rng.choice(TIMES)
        if rng.random() < 0.3:
            details[name + "_100ns"] = rng.choice(TIMES)
    elif choice == 2:
        details["timestamp"] = rng.choice((1704067200, 1.5, True, None, 0))
    elif choice == 3:
        row["profile_ref"] = rng.choice((5, "nonexistent", "", None, ["eventlog-event"], "eventlog-event"))
    elif choice == 4:
        row["context_ref"] = rng.choice((False, None, 0, "x", True, 1))
    elif choice == 5:
        row["path"] = rng.choice(("other/path", None, 7, "", row.get("path")))
    elif choice == 6:
        row["details"] = rng.choice((None, [], "", 0))
    elif choice == 7:
        row.pop("details")
    elif choice == 8:
        details["channel"] = rng.choice(("Security", "SECURITY", "ǅ", "ß", "İstanbul", "", " ", None, 3, 2.5, False))
    elif choice == 9:
        details["level"] = rng.choice(("4", 4, "0x4", "", None, "4.0", 4.0))
    elif choice == 10:
        details.pop(rng.choice(("level", "channel", "record_id")), None)
    elif choice == 11 and containers:
        details[rng.choice(("record_id", "level", "channel", "timestamp"))] = rng.choice(({}, [], {"a": 1}, [1]))
    elif choice == 12:
        details["deep"] = json.loads("[" * 200 + "]" * 200) if rng.random() < 0.5 else "x"
    elif choice == 13:
        details["event_id"] = rng.choice(("4624", 4624, "４６２４", "abc", "", None))


def mutate_text(line: str, rng: random.Random) -> str:
    choice = rng.randrange(16)
    if choice == 0:
        return line.replace('"timestamp":', '"time\\u0073tamp":', 1)
    if choice == 1:
        return line.replace('"details":{', '"details":{"timestamp":"1999-01-01T00:00:00Z",', 1)
    if choice == 2:
        return line[:-1] + ',"details":{"timestamp":"2001-01-01T00:00:00Z","record_id":"77"}}'
    if choice == 3:
        return line.replace('"record_id":', '"record_id":' + rng.choice(NUMBERS) + ',"record_id_x":', 1)
    if choice == 4:
        return line.replace('"details":{', '"details":{"record_id":' + rng.choice(NUMBERS) + ",", 1)
    if choice == 5:
        return "\ufeff" + line
    if choice == 6:
        return rng.choice(("\x0c", "\x0b", "\t", " ", "\x1c", "\x85")) + line
    if choice == 7:
        return line.replace('"timestamp":"', '"timestamp":"\\u0032', 1).replace('"timestamp":"\\u00322', '"timestamp":"\\u0032', 1)
    if choice == 8:
        return line.replace('"level":', '"level":' + rng.choice(NUMBERS) + ',"x_level":', 1)
    if choice == 9:
        return line.replace('"source_index":', '"source_index":1e400,"x_si":', 1)
    if choice == 10:
        return line.replace('"channel":', '"channel":"\\ud83d\\ude00\\u00e9",' '"x_ch":', 1)
    if choice == 11:
        return line.replace('"record_id":"', '"record_id":"\\ud800', 1)
    if choice == 12:
        return line + "  \t"
    if choice == 13:
        return line.replace('"details":{', '"details" :\t{ ', 1).replace(",", " , ", 3)
    if choice == 14:
        return line.replace('"timestamp":', '"timestamp":NaN,"x_t":', 1)
    return line


_KEYS = (
    "timestamp", "details.record_id", "details.evtx_record_size", "details.source_index",
    "details.event_id", "details.channel", "details.level", "details.usn", "details.file_path",
    "details.event_data",
)
_PROFILES = {
    "eventlog-event": {
        "details": {"channel": "base", "level": 3},
        "contexts": {"a.evtx": {"details": {"channel": "per-file"}}},
        "codes": {"file_path": ["one", "two"]},
    },
}


def fuzz_lines(rows: int, seed: int, containers: bool):
    rng = random.Random(seed)
    for index in range(rows):
        details = {
            "timestamp": "2024-01-01T00:00:00.123456Z",
            "timestamp_100ns": f"2024-01-01T00:00:00.123456{index % 10}Z",
            "record_id": str(index % 57), "event_id": index % 11, "level": 4,
            "evtx_record_size": 80.0, "source_index": index,
            "file_path": index % 2, "usn": 2**53 + index,
        }
        if index % 3:
            details["channel"] = "Application"
        row = {
            "profile_ref": "eventlog-event", "context_ref": True,
            "path": "a.evtx" if index % 2 else "b.evtx", "details": details,
        }
        if rng.random() < 0.6:
            mutate_object(row, rng, containers)
        line = json.dumps(row, ensure_ascii=rng.random() < 0.3, separators=(",", ":") if rng.random() < 0.8 else None)
        if rng.random() < 0.6:
            line = mutate_text(line, rng)
        data = line.encode("utf-8", "surrogatepass")
        roll = rng.random()
        if roll < 0.002:
            data = data.replace(b'"Application"', b'"Appl\xffcation"', 1)
        elif roll < 0.004:
            data = data[:1] + b"\x00" + data[1:]
        elif roll < 0.006:
            data = data[: len(data) // 2]
        yield data + (b"\r\n" if rng.random() < 0.1 else b"\n")


def build(records, key, profiles, engine, limit=None):
    with patch.dict(os.environ, {"RAPIDTRIAGE_VIEWER_SCAN_ENGINE": engine}):
        return artifact_sort.build_sort_index(records, key, profiles, record_limit=limit)


class ViewerSortScanTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.records = Path(temp.name) / "rows.jsonl"

    def test_unknown_setting_points_to_the_engine_on_a_ready_sort_page(self):
        warn_fallback_notice.cache_clear()
        self.addCleanup(warn_fallback_notice.cache_clear)
        self.records.write_bytes(b'{"details":{"level":1}}')
        with self.assertLogs("rapidtriage.core.native_engines", level="WARNING") as logs:
            index = build(self.records, "details.level", None, "typo")
        self.assertEqual(index.engine, "python")
        notice = "\n".join(logs.output)
        self.assertIn("RAPIDTRIAGE_VIEWER_SCAN_ENGINE='typo'", notice)
        self.assertIn("sort.engine", notice)
        self.assertNotIn("rapidtriage doctor", notice)

    def test_missing_native_extension_records_python_fallback(self):
        self.records.write_bytes(b'{"details":{"level":2}}\n{"details":{"level":1}}')
        with patch("rapidtriage.core.native_accel._EXTENSION", None):
            index = build(self.records, "details.level", None, "auto")
        self.assertEqual("python", index.engine)
        self.assertEqual([1, 0], list(index.ascending))


class ViewerSortScanParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not hasattr(extension(), "SortKeyScan"):
            if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                raise AssertionError("rapidcore_native is missing the viewer sort scan")
            raise unittest.SkipTest("build rapidcore_native for the native viewer sort comparisons")

    def setUp(self):
        no_aliases = patch.object(artifact_sort, "_columns", lambda: ({}, frozenset()))
        no_aliases.start()
        self.addCleanup(no_aliases.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.records = Path(temp.name) / "rows.jsonl"

    def assert_same_index(self, key, profiles=None, limit=None):
        expected = build(self.records, key, profiles, "python", limit)
        actual = build(self.records, key, profiles, "rust", limit)
        self.assertEqual("python", expected.engine)
        self.assertEqual("rust", actual.engine)
        for field in ("ascending", "descending", "offsets", "invalid"):
            self.assertEqual(getattr(expected, field).tobytes(), getattr(actual, field).tobytes(), field)
        self.assertEqual((expected.size, expected.mtime_ns), (actual.size, actual.mtime_ns))

    def assert_same_error(self, key, exception, profiles=None):
        with self.assertRaises(exception) as expected:
            build(self.records, key, profiles, "python")
        with self.assertRaises(type(expected.exception)) as actual:
            build(self.records, key, profiles, "rust")
        self.assertEqual(type(expected.exception), type(actual.exception))
        self.assertEqual(str(expected.exception), str(actual.exception))

    def test_unreadable_input_preserves_python_io_errors(self):
        self.assert_same_error("timestamp", FileNotFoundError)
        self.records.mkdir()
        self.assert_same_error("timestamp", OSError)

    def test_boundary_rows_have_identical_orders_offsets_and_invalid_records(self):
        lines = [
            b"", b" \t", b"{}", b"{broken", b"[]", b"not an object",
            b'\x0b{"details":"x"}', b'{"details":["non-object"]}', b'{"details":null}',
            b'{"details":{"timestamp":NaN,"record_id":Infinity}}', b'{"unrelated":"\xff"}',
            b'{"details":{"timestamp":"  ","timestamp_utc":"2024-03-30"}}',
            b'{"details":{"record_id":{},"record_id":"12"}}',
            '{"details":{"record_id":12}}'.encode("utf-16le"),
        ]
        for timestamp in TIMES:
            lines.append(json.dumps({"details": {"timestamp": timestamp}}).encode())
        for number in NUMBERS:
            lines.append(('{"details":{"record_id":' + number + "}}").encode())
        self.records.write_bytes(b"\r\n".join(lines))  # final line has no terminator
        for key in ("timestamp", "details.record_id"):
            with self.subTest(key=key):
                self.assert_same_index(key)

    def test_invalid_escapes_and_control_characters_in_unselected_fields(self):
        self.records.write_bytes(b"\n".join((
            br'{"unused":"\q","details":{"level":1}}',
            br'{"details":{"ignored":"\uxy00","level":2}}',
            b'{"unused":["a\x01b"],"details":{"level":3}}',
            br'{"unused":["\ud800"],"details":{"level":4}}',
        )))
        expected = build(self.records, "details.level", None, "python")
        self.assertEqual([0, 1, 2], list(expected.invalid))
        self.assert_same_index("details.level")

    def test_deep_unselected_array_follows_the_runtime_decoder_limit(self):
        depth = 100_000
        self.records.write_bytes(b'{"unused":' + b"[" * depth + b"0" + b"]" * depth + b',"details":{"level":1}}')
        # The C JSON decoder and Python call stack have separate limits on
        # newer interpreters. Both outcomes are part of the viewer contract.
        try:
            build(self.records, "details.level", None, "python")
        except RecursionError as expected:
            with self.assertRaises(RecursionError) as actual:
                build(self.records, "details.level", None, "rust")
            self.assertEqual(str(expected), str(actual.exception))
        else:
            self.assert_same_index("details.level")

    @patch.object(logging.getLogger("rapidtriage.api.app.jsonl_records"), "disabled", True)
    def test_fixed_seed_mutations_match_for_each_sort_key_and_live_limit(self):
        with self.records.open("wb") as records:
            records.writelines(fuzz_lines(40_000, 20261201, False))
        for key in _KEYS:
            for limit in (None, 1, 777, 19_999):
                with self.subTest(key=key, limit=limit):
                    self.assert_same_index(key, _PROFILES, limit)

    @patch.object(logging.getLogger("rapidtriage.api.app.jsonl_records"), "disabled", True)
    def test_seeded_containers_and_scalars_preserve_the_first_sort_error(self):
        with self.records.open("wb") as records:
            records.writelines(fuzz_lines(20_000, 20261202, True))
        for key in _KEYS:
            with self.subTest(key=key):
                if key in ("details.record_id", "details.level", "details.channel"):
                    self.assert_same_error(key, artifact_sort.SortUnsupported, _PROFILES)
                else:
                    self.assert_same_index(key, _PROFILES)

    def test_blank_batches_and_long_lines_preserve_offsets_and_warning_line_numbers(self):
        long_row = b'{"padding":"' + b"x" * (1024 * 1024) + b'","details":{"level":2}}'
        self.records.write_bytes(b"\n" * 4500 + long_row + b'\n{broken\n{"details":{"level":1}}')
        for engine in ("python", "rust"):
            with self.subTest(engine=engine):
                with self.assertLogs("rapidtriage.api.app.jsonl_records", "WARNING") as logged:
                    index = build(self.records, "details.level", None, engine)
                self.assertEqual(engine, index.engine)
                self.assertEqual([4500, 4501 + len(long_row), 4509 + len(long_row)], list(index.offsets))
                self.assertEqual([2, 0, 1], list(index.ascending))
                self.assertEqual([1], list(index.invalid))
                self.assertIn("line 4502", logged.output[0])

    def test_a_code_without_a_label_is_no_time_and_no_other_label(self):
        stamps = ["2024-01-02T00:00:00Z", "2024-01-01T00:00:00Z"]
        profiles = {"eventlog-event": {"codes": {"file_path": ["one", "two"], "timestamp": stamps}}}
        rows = [{"timestamp": code, "file_path": other} for code in (0, 1, -1, 2, 2**70, True) for other in (1, -1, 3)]
        self.records.write_bytes(b"\n".join(json.dumps({"profile_ref": "eventlog-event", "details": row}).encode() for row in rows))
        self.assert_same_index("timestamp", profiles)
        self.assertEqual(list(build(self.records, "timestamp", profiles, "rust").ascending)[:6], [3, 4, 5, 0, 1, 2])
        self.assert_same_error("details.file_path", artifact_sort.SortUnsupported, profiles)

    def test_nonempty_nonobject_details_preserve_profile_expansion_error(self):
        self.records.write_bytes(b'{"profile_ref":"eventlog-event","details":"x"}')
        self.assert_same_error("timestamp", ValueError, _PROFILES)

    def test_text_budget_error_precedes_a_later_bad_record(self):
        self.records.write_bytes(
            b'{"details":{"level":"one"}}\n'
            b'{"details":{"level":"two"}}\n'
            b'{"profile_ref":"eventlog-event","details":"x"}'
        )
        with patch.dict(os.environ, {"RAPIDTRIAGE_SORT_MAX_TEXT_BYTES": "80"}):
            self.assert_same_error("details.level", artifact_sort.SortUnsupported, _PROFILES)

    def test_record_limit_precedes_unread_tail_and_record_cap(self):
        self.records.write_bytes(b'{"details":{"level":2}}\n{broken\n{"details":{"level":{}}}')
        with patch.dict(os.environ, {"RAPIDTRIAGE_SORT_MAX_RECORDS": "2"}):
            for limit in (0, 1, 2):
                with self.subTest(limit=limit):
                    self.assert_same_index("details.level", limit=limit)
            self.assert_same_error("details.level", artifact_sort.SortUnsupported)

    @unittest.skipUnless(hasattr(sys, "set_int_max_str_digits"), "requires configurable JSON integer limit")
    def test_python_integer_digit_limit_applies_to_unprojected_members(self):
        original = sys.get_int_max_str_digits()
        self.addCleanup(sys.set_int_max_str_digits, original)
        sys.set_int_max_str_digits(640)
        self.records.write_bytes(b'{"unused":' + b"1" * 641 + b',"details":{"level":1}}')
        self.assert_same_index("details.level")
