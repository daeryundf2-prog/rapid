"""Which byte ranges are read: sparse lastlog extents, short login logs, and windows of a large memory dump.

lseek(2) SEEK_DATA / SEEK_HOLE semantics are simulated, so the extent arithmetic is checked on every system:
SEEK_DATA returns the next data offset at or after the argument (ENXIO when only a hole remains) and
SEEK_HOLE the next hole, where the end of the file counts as one.
"""

from __future__ import annotations

import errno
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import linux_login
from rapidtriage.artifacts.memory import dump_scan
from tests.test_linux_login_accounting import lastlog, utmp

WIDTH = 292
SEEK_DATA, SEEK_HOLE = 3, 4
MIB = 1024 * 1024


class SparseHandle:
    def __init__(self, size: int, extents: list[tuple[int, int]], *, error: int = 0) -> None:
        self.size = size
        self.extents = extents
        self.error = error

    def seek(self, offset: int, whence: int = 0) -> int:
        if self.error:
            raise OSError(self.error, "seek")
        if offset >= self.size:
            raise OSError(errno.ENXIO, "past the end")
        for start, end in self.extents:
            if offset < end:
                if whence == SEEK_DATA:
                    return max(offset, start)
                return end if offset >= start else offset
        if whence == SEEK_DATA:
            raise OSError(errno.ENXIO, "only a hole remains")
        return offset


class SlotRangeTests(unittest.TestCase):
    def ranges(self, extents: list[tuple[int, int]], slots: int = 1000, *, error: int = 0, sparse: bool = True) -> list[tuple[int, int]]:
        handle = SparseHandle(slots * WIDTH, extents, error=error)
        with patch.object(os, "SEEK_DATA", SEEK_DATA, create=True), patch.object(os, "SEEK_HOLE", SEEK_HOLE, create=True):
            return [(item.start, item.stop) for item in linux_login._slot_ranges(handle, slots, WIDTH, sparse)]

    def test_records_across_block_edges_are_read_whole(self) -> None:
        """A 4096-byte block starts at 14.03 and ends at 28.05 records of 292 bytes: slots 14 to 28 touch it."""
        self.assertEqual(self.ranges([(4096, 8192)]), [(14, 29)])
        self.assertEqual(self.ranges([(0, 4096), (40960, 45056)]), [(0, 15), (140, 155)])

    def test_two_extents_inside_one_record_read_it_once(self) -> None:
        """Slot 3 is 876-1167: both extents touch it, only the second one reaches slot 4."""
        self.assertEqual(self.ranges([(1000, 1010), (1100, 1200), (2920, 2921)]), [(3, 4), (4, 5), (10, 11)])

    def test_last_extent_ends_at_the_last_whole_record(self) -> None:
        """The file end is not a record boundary promise: a slot beyond ``slots`` does not exist."""
        self.assertEqual(self.ranges([(0, 10 * WIDTH + 5)], slots=10), [(0, 10)])
        self.assertEqual(self.ranges([], slots=10), [])

    def test_systems_without_extent_information_read_everything(self) -> None:
        for number in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
            with self.subTest(errno=number):
                self.assertEqual(self.ranges([(0, 1)], slots=10, error=number), [(0, 10)])
        self.assertEqual(self.ranges([(0, 1)], slots=10, sparse=False), [(0, 10)])
        with self.assertRaises(OSError):
            self.ranges([(0, 1)], slots=10, error=errno.EIO)


class LoginFileTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "log"

    def rows(self, kind: str, accounts=None) -> tuple[list[dict], dict]:
        *rows, summary = linux_login._parse_file(self.path, kind, accounts)
        return [r.details for r in rows], summary.details

    def test_lastlog_slot_number_is_the_uid(self) -> None:
        """lastlog(5): the record of UID n is at n * sizeof(struct lastlog); ll_time 0 means never logged in."""
        never = struct.pack("<i32s256s", 0, b"tty9", b"stale.example")
        self.path.write_bytes(bytes(WIDTH) + lastlog() + never + lastlog())
        rows, summary = self.rows("lastlog", ({1: "one", 3: ""}, "complete"))
        self.assertEqual([(r["uid"], r["user"], r["source_offset"]) for r in rows], [(1, "one", WIDTH), (3, "", 3 * WIDTH)])
        self.assertEqual({(r["tty"], r["host"], r["timestamp"]) for r in rows}, {("tty1", "example.org", "2023-11-14T22:13:20+00:00")})
        self.assertEqual((summary["damaged_records"], summary["rows_emitted"]), (1, 2))

    def test_utmp_time_is_signed_and_bad_records_are_counted(self) -> None:
        """utmp(5) on x86: ut_tv is int32 seconds + int32 us at 340; types run from 0 (EMPTY) to 9 (ACCOUNTING)."""
        before_epoch = bytearray(utmp())
        struct.pack_into("<i", before_epoch, 340, -1)
        self.path.write_bytes(bytes(before_epoch) + utmp(kind=10) + utmp(usec=1_000_000) + bytes(384) + utmp(kind=9))
        rows, summary = self.rows("wtmp")
        *rows, named = rows
        self.assertEqual((named["parser_error"], named["reason"]), (True, "source-cut"))
        self.assertIn("2건은 손상되어 읽지 못했습니다", named["reason_ko"])
        self.assertEqual([(r["timestamp"], r["type_name"], r["source_index"]) for r in rows],
                         [("1969-12-31T23:59:59.123456+00:00", "USER_PROCESS", 0), ("2023-11-14T22:13:20.123456+00:00", "ACCOUNTING", 4)])
        self.assertEqual((summary["records_examined"], summary["damaged_records"], summary["coverage_status"]), (5, 2, "partial"))


class ScanRangeTests(unittest.TestCase):
    LIMIT = 256 * MIB
    WINDOW = 64 * MIB

    def test_a_file_within_the_limit_is_read_completely(self) -> None:
        self.assertEqual(dump_scan.build_scan_ranges(0), [])
        self.assertEqual(dump_scan.build_scan_ranges(-1), [])
        self.assertEqual(dump_scan.build_scan_ranges(1), [(0, 1)])
        self.assertEqual(dump_scan.build_scan_ranges(self.LIMIT), [(0, self.LIMIT)])

    def test_a_large_dump_is_sampled_at_start_thirds_and_end(self) -> None:
        """Documented policy: four windows of a quarter of the 256 MiB limit; the first and the last byte are
        always covered. 3 GiB: centres at 1 and 2 GiB, 32 MiB to each side."""
        size = 3072 * MIB
        self.assertEqual(
            dump_scan.build_scan_ranges(size),
            [(0, self.WINDOW), (992 * MIB, 1056 * MIB), (2016 * MIB, 2080 * MIB), (3008 * MIB, size)],
        )
        self.assertEqual(dump_scan.scanned_bytes(dump_scan.build_scan_ranges(size)), self.LIMIT)

    def test_ranges_never_overlap_or_leave_the_file(self) -> None:
        """An overlap would report one string twice at the same offset and claim more coverage than was read."""
        for size in (self.LIMIT + 1, self.LIMIT + 5 * MIB + 3, 300 * MIB, 700 * MIB + 1, 5000 * MIB + 7):
            with self.subTest(size=size):
                ranges = dump_scan.build_scan_ranges(size)
                self.assertEqual((ranges[0][0], ranges[-1][1]), (0, size))
                self.assertTrue(all(start < end for start, end in ranges))
                self.assertTrue(all(left[1] < right[0] for left, right in zip(ranges, ranges[1:])))
                self.assertLessEqual(dump_scan.scanned_bytes(ranges), self.LIMIT)


class DumpScanOffsetTests(unittest.TestCase):
    def scan(self, data: bytes, ranges: list[tuple[int, int]]) -> list[dict]:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.raw"
            path.write_bytes(data)
            with patch.object(dump_scan, "MEMORY_DUMP_CHUNK_SIZE", 4096):
                return dump_scan.scan_memory_dump(path, ranges)

    def test_offsets_are_file_offsets_in_every_window_and_encoding(self) -> None:
        """The cited offset must lead to the bytes: in a later window, a later chunk, and for UTF-16LE text at an
        odd window start (two bytes per character)."""
        data = bytearray(20_000)
        placed = {"ansi": (9_000, b"https://ansi.example/a"), "wide": (14_002, "https://wide.example/b".encode("utf-16-le")), "outside": (6_000, b"https://skipped.example/")}
        for offset, raw in placed.values():
            data[offset : offset + len(raw)] = raw
        found = {p["value"]: p["offset"] for p in self.scan(bytes(data), [(0, 4096), (8_001, 20_000)]) if p["type"] == "url"}
        self.assertEqual(found, {"https://ansi.example/a": 9_000, "https://wide.example/b": 14_002})

    def test_wide_addresses_are_found_like_ansi_ones(self) -> None:
        """192.0.2.0/24 and 203.0.113.0/24 are documentation networks (RFC 5737)."""
        data = bytearray(8_000)
        for offset, raw in ((102, " connect 203.0.113.77 port".encode("utf-16-le")), (2_000, b" connect 192.0.2.9 port"), (3_000, "a.b@example.test".encode("utf-16-le"))):
            data[offset : offset + len(raw)] = raw
        pivots = self.scan(bytes(data), [(1, 8_000)])
        self.assertEqual({(p["value"], p["offset"]) for p in pivots if p["type"] == "ip"}, {("203.0.113.77", 102 + 18), ("192.0.2.9", 2_009)})
        self.assertEqual([p["offset"] for p in pivots if p["type"] == "email"], [3_000])

    def test_a_value_on_a_chunk_seam_is_read_once_and_whole(self) -> None:
        """Every position around the seam at 4096, in both encodings, gives the pivots of the same bytes far from it."""
        key = "-".join(["000011"] * 8)
        for text in ("connect 203.0.113.77 port", "https://files.example.test/plan.pdf", "alice.smith@example.test", key,
                     "\0USERNAME=analyst\0", "\0ComSpec=C:\\Windows\\cmd.exe\0", "run powershell.exe -enc AAAA"):
            for encoding in ("latin-1", "utf-16-le"):
                raw = text.encode(encoding)
                expected = None
                for start in (6_000, *range(4096 - len(raw) - 2, 4098, 2), 4096 - 520, 4096 - 2_050):
                    data = bytearray(8_192)
                    data[start : start + len(raw)] = raw
                    found = [{**p, "offset": p["offset"] - start} for p in self.scan(bytes(data), [(0, 8_192)])]
                    expected = found if expected is None else expected
                    with self.subTest(text=text, encoding=encoding, start=start):
                        self.assertEqual(found, expected)
        self.assertTrue(expected)

    def test_a_value_cut_by_the_start_or_end_of_a_window(self) -> None:
        """A large dump is read in windows. An address belongs to the window with its first byte, whole."""
        data = bytearray(12_000)
        data[4_990:5_015] = b"connect 203.0.113.77 port"
        data[8_990:9_013] = b"connect 192.0.2.99 port"[:23]
        for window, expected in (((5_005, 9_003), ["192.0.2.99"]), ((4_990, 5_005), ["203.0.113.77"]), ((5_015, 8_990), [])):
            with self.subTest(window=window):
                self.assertEqual([p["value"] for p in self.scan(bytes(data), [window]) if p["type"] == "ip"], expected)


if __name__ == "__main__":
    unittest.main()
