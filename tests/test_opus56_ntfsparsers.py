"""NTFS metadata parsers: results an examiner would have believed although the bytes said otherwise.

Every input is synthetic and built from the on-disk layouts.
"""

from __future__ import annotations

import io
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.filesystem import build_indx_entry_record
from rapidtriage.core import url_carving
from rapidtriage.core.filetime import parse_iso_utc
from rapidtriage.core.ntfs_indx import NODE_HEADER_OFFSET, parse_indx_blob
from rapidtriage.core.ntfs_logfile import (
    LogFileScan,
    file_name_candidates,
    iter_logfile_rows,
)
from rapidtriage.core.ntfs_metadata import NTFSMetadataError, extract_ntfs_metadata
from rapidtriage.core.ntfs_unalloc import (
    NtfsUnallocError,
    _read_bitmap_native,
    bitmap_data_attribute,
    iter_unallocated_chunks,
    open_unallocated_image,
)
from rapidtriage.core.ntfs_volume import parse_volume_record
from tests import ntfs_r3_fixtures as fx
from tests import ntfs_synthetic as syn
from tests.ntfs_volume_gen import encode_runs
from tests.test_rapid_ntfs_parity import run_ntfs_meta

TIMES = tuple(syn.ticks(1, salt) for salt in range(4))
ROOT = syn.reference(5, 5)
END_ENTRY = struct.pack("<QHHI", 0, 16, 0, 2)
FIRST_ENTRY = 0x40


def index_entry(record: int, name: str, times: tuple[int, ...] = TIMES) -> bytes:
    key = syn.file_name(name, ROOT, times)  # type: ignore[arg-type]
    length = (16 + len(key) + 7) & ~7
    return (struct.pack("<QHHI", syn.reference(record, 1), length, len(key), 0) + key).ljust(length, b"\0")


def index_node(allocated: list[bytes], slack: bytes = b"") -> bytes:
    page = bytearray(4096)
    page[:4] = b"INDX"
    body = b"".join(allocated) + END_ENTRY
    header = (FIRST_ENTRY - NODE_HEADER_OFFSET, FIRST_ENTRY - NODE_HEADER_OFFSET + len(body), 4096 - NODE_HEADER_OFFSET, 0)
    struct.pack_into("<IIII", page, NODE_HEADER_OFFSET, *header)
    page[FIRST_ENTRY : FIRST_ENTRY + len(body)] = body
    page[FIRST_ENTRY + len(body) : FIRST_ENTRY + len(body) + len(slack)] = slack
    return bytes(fx._fixup(page, 0x28))


def node_after_delete(entries: list[bytes], removed: int) -> bytes:
    """The node once entry ``removed`` is deleted: everything after it, end entry included, moves down over it."""
    before = b"".join(entries) + END_ENTRY
    start = sum(map(len, entries[:removed]))
    kept = before[:start] + before[start + len(entries[removed]) :]
    return index_node([kept[: -len(END_ENTRY)]], before[len(kept) :])


class IndxNameTests(unittest.TestCase):
    NAMES = ("invoice_\u202efdp.exe", "Screenshot 9.41.05\u202fAM.png", "보고서\u3000최종.hwp", "a\u00a0b.doc", "wsl\uf03aname")

    def test_names_with_format_space_or_private_use_characters_are_listed(self) -> None:
        entries = [index_entry(100 + index, name) for index, name in enumerate(self.NAMES)]
        for region, blob in (("allocated", index_node(entries)), ("slack", index_node([], b"".join(entries)))):
            with self.subTest(region=region):
                rows, _scan = parse_indx_blob(blob)
                self.assertEqual([(row["entry_region"], row["file_name"]) for row in rows], [(region, name) for name in self.NAMES])
        self.assertEqual([item["name"] for entry in entries for item in file_name_candidates(entry)], list(self.NAMES))

    def test_live_entry_with_unusual_content_is_a_flagged_row_not_a_missing_one(self) -> None:
        cases = (
            (index_entry(1, "far.txt", (0x7FFF_FFFF_FFFF_FFFF, *TIMES[1:])), "far.txt", "filetime-implausible"),
            (index_entry(2, "zero.txt", (0, 0, 0, 0)), "zero.txt", "filetime-implausible"),
            (index_entry(3, "posix:name"), "posix:name", "name-illegal-characters"),
            (index_entry(4, "lone\ud800.txt"), "lone\ufffd.txt", "name-not-utf16"),
        )
        rows, scan = parse_indx_blob(index_node([entry for entry, _name, _warning in cases]))
        self.assertEqual([row["file_name"] for row in rows], [name for _entry, name, _warning in cases])
        for row, (_entry, _name, warning) in zip(rows, cases, strict=True):
            self.assertIn(warning, row["warnings"])
        self.assertEqual(scan.rejected_candidates, 0)

    def test_dos_and_unix_epoch_times_do_not_hide_a_slack_name(self) -> None:
        dos_1980_in_kst = fx.filetime("1979-12-31T15:00:00Z")
        unix_epoch = fx.filetime("1970-01-01T00:00:00Z")
        slack = index_entry(1, "zip1980.dll", (TIMES[0], dos_1980_in_kst, *TIMES[2:])) + index_entry(
            2, "epoch.txt", (TIMES[0], unix_epoch, *TIMES[2:])
        )
        rows, _scan = parse_indx_blob(index_node([], slack))
        self.assertEqual([row["modified_at"] for row in rows], ["1979-12-31T15:00:00+00:00", "1970-01-01T00:00:00+00:00"])

    def test_deleted_last_entry_is_recovered_without_a_file_reference(self) -> None:
        entries = [index_entry(200, "alpha.txt"), index_entry(201, "bravo.txt"), index_entry(202, "zz_exfil_list.xlsx")]
        rows, scan = parse_indx_blob(node_after_delete(entries, 2))
        self.assertEqual([row["file_name"] for row in rows if row["entry_region"] == "allocated"], ["alpha.txt", "bravo.txt"])
        slack = [row for row in rows if row["entry_region"] == "slack"]
        self.assertEqual([row["file_name"] for row in slack], ["zz_exfil_list.xlsx"])
        self.assertIsNone(slack[0]["file_reference"])
        self.assertIn("index-entry-header-overwritten", slack[0]["warnings"])
        details = build_indx_entry_record(Path("sample.indx"), slack[0], 2, scan, {}, "demo").details
        self.assertTrue(details["deleted_hint"])
        self.assertEqual((details["record_number"], details["file_reference"]), ("", ""))

    def test_moved_copy_of_a_live_entry_is_not_reported_deleted(self) -> None:
        entries = [index_entry(200, "alpha.txt"), index_entry(201, "bravo.txt"), index_entry(202, "delta.txt")]
        rows, _scan = parse_indx_blob(node_after_delete(entries, 1))
        slack = [row for row in rows if row["entry_region"] == "slack"]
        self.assertEqual([(row["file_name"], row["also_in_allocated"]) for row in slack], [("delta.txt", True)])


def log_page(blob: bytes, next_record: int, last_lsn: int, *, copy_of: int | None = None) -> bytes:
    page = bytearray(fx.PAGE)
    page[:4] = b"RCRD"
    page[fx.DATA_OFFSET : fx.DATA_OFFSET + len(blob)] = blob
    struct.pack_into("<QIHHH", page, 8, last_lsn if copy_of is None else copy_of, 0, 1, 1, next_record)
    struct.pack_into("<Q", page, 0x20, last_lsn)
    return bytes(fx._fixup(page, 0x28))


def single_record_page(home: int, name: str, *, sequence: int = 3, copy_of: int | None = None) -> bytes:
    lsn = fx.lsn_for(home + fx.DATA_OFFSET, sequence)
    record = fx.log_record(lsn=lsn, redo_op=0x0E, undo_op=0, redo=fx.file_name_value(name, parent=5, created="2024-05-01T10:00:00Z"))
    return log_page(record, fx.DATA_OFFSET + len(record), lsn, copy_of=copy_of)


class LogFileTests(unittest.TestCase):
    EMPTY = b"\xff" * fx.PAGE
    RESTART = fx.rstr_page(fx.lsn_for(6 * fx.PAGE)) * 2
    SPAN_HOME = 40 * fx.PAGE

    def parse(self, blob: bytes) -> tuple[list[dict[str, object]], LogFileScan]:
        scan = LogFileScan()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "LogFile.bin"
            path.write_bytes(blob)
            return list(iter_logfile_rows(path, scan=scan, cluster_size=4096)), scan

    def spanning(self) -> tuple[bytes, int, bytes]:
        """``(page data, LSN, continuation)`` of a record whose file name lies in the continuation."""
        first = fx.log_record(lsn=fx.lsn_for(self.SPAN_HOME + fx.DATA_OFFSET), redo_op=0x1B, undo_op=0, redo=bytes(3000))
        lsn = fx.lsn_for(self.SPAN_HOME + fx.DATA_OFFSET + len(first))
        redo = bytes(1200) + fx.file_name_value("real_evidence.docx", parent=5, created="2024-05-01T10:00:00Z")
        big = fx.log_record(lsn=lsn, redo_op=0x0E, undo_op=0, redo=redo)
        room = fx.PAGE - fx.DATA_OFFSET - len(first)
        return first + big[:room], lsn, big[room:]

    def test_tail_copy_whose_home_is_near_the_start_is_one_operation(self) -> None:
        home = 5 * fx.PAGE
        blob = self.RESTART + single_record_page(home, "once.docx", copy_of=home) + self.EMPTY * 2 + single_record_page(home, "once.docx")
        rows, scan = self.parse(blob)
        self.assertEqual([(row["file_name"], row["page_offset"]) for row in rows], [("once.docx", home)])
        self.assertEqual((scan.record_count, scan.duplicate_lsn_records), (1, 1))

    def test_tail_copy_without_its_home_page_is_still_emitted(self) -> None:
        home = 5 * fx.PAGE
        rows, scan = self.parse(self.RESTART + single_record_page(home, "only_copy.docx", copy_of=home) + self.EMPTY * 3)
        self.assertEqual([(row["file_name"], row["lsn_page_match"]) for row in rows], [("only_copy.docx", False)])
        self.assertEqual(scan.record_count, 1)

    def test_copied_spanning_record_is_not_joined_with_an_unrelated_slot(self) -> None:
        data, lsn, rest = self.spanning()
        previous = self.SPAN_HOME - fx.PAGE
        rows, _scan = self.parse(
            self.RESTART
            + log_page(data, fx.PAGE, lsn, copy_of=self.SPAN_HOME)
            + single_record_page(previous, "innocent_other.txt", copy_of=previous)
            + self.EMPTY * 35
            + single_record_page(previous, "innocent_other.txt")
            + log_page(data, fx.PAGE, lsn)
            + log_page(rest, fx.DATA_OFFSET + len(rest), lsn)
        )
        self.assertEqual([row["file_name"] for row in rows if row["lsn"] == lsn], ["real_evidence.docx"])
        self.assertEqual([row.get("file_name") for row in rows].count("innocent_other.txt"), 1)

    def test_copied_spanning_record_without_its_home_page_is_counted_unresolved(self) -> None:
        data, lsn, _rest = self.spanning()
        span_start = fx.DATA_OFFSET + 8 * (lsn - fx.lsn_for(self.SPAN_HOME + fx.DATA_OFFSET))
        for next_record in (fx.PAGE, span_start):
            with self.subTest(next_record=next_record):
                copy = log_page(data, next_record, lsn, copy_of=self.SPAN_HOME)
                rows, scan = self.parse(self.RESTART + copy + self.EMPTY * 3)
                self.assertEqual([row.get("spanning_reassembled") for row in rows], [None, False])
                self.assertEqual(scan.unresolved_spanning_records, 1)

    def test_record_at_the_write_frontier_is_not_joined_with_the_previous_pass(self) -> None:
        data, lsn, _rest = self.spanning()
        old_page = single_record_page(self.SPAN_HOME + fx.PAGE, "old_pass.txt", sequence=2)
        rows, scan = self.parse(self.RESTART + self.EMPTY * 38 + log_page(data, fx.PAGE, lsn) + old_page)
        frontier = next(row for row in rows if row["lsn"] == lsn)
        self.assertNotIn("file_name", frontier)
        self.assertFalse(frontier["spanning_reassembled"])
        self.assertEqual(scan.unresolved_spanning_records, 1)
        self.assertEqual([row["file_name"] for row in rows if row.get("file_name")], ["old_pass.txt"])


def record_4k(number: int, attributes: list[bytes]) -> bytes:
    """A 4096-byte FILE record with the eight 512-byte strides Windows writes, also on 4Kn disks."""
    record = bytearray(syn.mft_record(syn.MftSpec(number), size=4096))
    offset = struct.unpack_from("<H", record, 0x14)[0]
    record[offset:] = bytes(4096 - offset)
    for attribute in attributes:
        record[offset : offset + len(attribute)] = attribute
        offset += len(attribute)
    struct.pack_into("<I", record, offset, 0xFFFFFFFF)
    struct.pack_into("<I", record, 0x18, offset + 8)
    return bytes(fx._fixup(record, 0x30))


class FourKiloByteSectorTests(unittest.TestCase):
    PREFIX = syn._resident(0x10, syn.standard_information(TIMES), attribute_id=0)  # type: ignore[arg-type]

    def test_volume_label_across_a_512_byte_stride(self) -> None:
        label = "EVIDENCE-DISK-2024-SEOUL-HQ-01"
        record = record_4k(3, [self.PREFIX, syn._resident(0x50, bytes(0x130 - 40), attribute_id=2), syn._resident(0x60, label.encode("utf-16le"), attribute_id=4)])
        self.assertEqual(parse_volume_record(record, 4096).get("volume_label"), label)

    def test_bitmap_runlist_across_a_512_byte_stride(self) -> None:
        runs = [(1000 + index * 5000, 1 + index) for index in range(40)]
        data = syn._nonresident(0x80, encode_runs(runs), attribute_id=1, real_size=4096)
        record = record_4k(6, [self.PREFIX, syn._resident(0x50, bytes(0x60), attribute_id=2), data])
        self.assertEqual(bitmap_data_attribute(record, 4096)[1], runs)


class UnallocatedTests(unittest.TestCase):
    def test_url_at_the_end_of_a_truncated_image_is_found(self) -> None:
        url = b"https://evidence.example.com/last"
        image = (bytes(65536 - 100) + url).ljust(65536, b"\0")
        for size in (65536, 65536 - 16):
            with self.subTest(size=size):
                windows = [
                    (window.data, window.image_offset, window.cutoff)
                    for window in iter_unallocated_chunks(io.BytesIO(image[:size]), 0, 4096, [(0, 32)], 1 << 30, chunk_bytes=32768)
                ]
                found = url_carving.scan_url_windows(windows, state=url_carving.UrlCarveState(None, 100))
                self.assertEqual([(row["url"], row["offset"]) for row in found], [(url.decode(), 65536 - 100)])

    def test_short_bitmap_is_an_error_not_a_smaller_free_area(self) -> None:
        clusters = 4096
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        struct.pack_into("<HB", boot, 0x0B, 512, 8)
        struct.pack_into("<QQ", boot, 0x28, clusters * 8, 4)
        boot[0x40] = 0xF6
        boot[510:512] = b"\x55\xaa"
        image = bytearray(clusters * 4096)
        image[:512] = boot
        record = syn.mft_record(syn.MftSpec(6, resident_data=bytes(10)))
        image[4 * 4096 + 6 * 1024 : 4 * 4096 + 7 * 1024] = record
        vbr = {"cluster_size": 4096, "mft_record_size": 1024, "mft_lcn": 4, "bytes_per_sector": 512}
        with self.assertRaisesRegex(NtfsUnallocError, "짧습니다"):
            _read_bitmap_native(io.BytesIO(bytes(image)), 0, vbr, clusters)

        def short_icat(command, output_path: Path):
            output_path.write_bytes(bytes(10))
            return subprocess.CompletedProcess(command, 0, b"", b"")

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "volume.dd"
            path.write_bytes(image)
            with self.assertRaisesRegex(NtfsUnallocError, "짧습니다"), open_unallocated_image(
                path, work_dir=Path(temp) / "work", stream_runner=short_icat, tool_resolver=lambda name: name
            ):
                pass


class UrlWindowTests(unittest.TestCase):
    def test_nested_url_result_does_not_depend_on_the_window_edge(self) -> None:
        url = "https://search.example.com/redirect?to=https://inner.example.org/page"
        for encoding in ("ascii", "utf-16le"):
            encoded = url.encode(encoding)
            for at in (1000, 65536 - 8192 - 20):
                with self.subTest(encoding=encoding, at=at), tempfile.TemporaryDirectory() as temp:
                    blob = bytearray(3 * 65536)
                    blob[at : at + len(encoded)] = encoded
                    path = Path(temp) / "x.unalloc"
                    path.write_bytes(blob)
                    with mock.patch.object(url_carving, "CHUNK_BYTES", 65536):
                        found, _scanned = url_carving.scan_url_source(
                            path, state=url_carving.UrlCarveState(None, 100), read_limit=len(blob)
                        )
                    self.assertEqual([(row["url"], row["offset"]) for row in found], [(url, at)])


class IsoTests(unittest.TestCase):
    def test_offset_past_the_calendar_is_unparseable_not_an_exception(self) -> None:
        self.assertIsNone(parse_iso_utc("0001-01-01T00:00:00+09:00"))
        self.assertIsNone(parse_iso_utc("9999-12-31T23:59:59-05:00"))


class PartitionZeroTests(unittest.TestCase):
    MMLS = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  000:000   0000000000   0000204799   0000204800   NTFS / exFAT (0x07)
"""

    def test_partition_starting_at_sector_zero_can_be_requested(self) -> None:
        def runner(command):
            output = self.MMLS if command[0] == "mmls" else ""
            return subprocess.CompletedProcess(command, 0, output, "")

        def stream_runner(command, output_path: Path):
            output_path.write_bytes(b"FILE" + bytes(1020))
            return subprocess.CompletedProcess(command, 0, b"", b"")

        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "disk.dd"
            image.write_bytes(b"\xeb\x52\x90NTFS    ".ljust(4096, b"\0"))
            options = {"runner": runner, "stream_runner": stream_runner, "tool_resolver": lambda name: name}
            manifest = extract_ntfs_metadata(image, Path(temp) / "meta", partition_start_sector=0, **options)
            self.assertEqual(manifest["partition"]["start_sector"], 0)
            self.assertEqual(manifest["partition"]["description"], "NTFS / exFAT (0x07)")
            with self.assertRaises(NTFSMetadataError):
                extract_ntfs_metadata(image, Path(temp) / "meta", partition_start_sector=7, **options)


class NtfsMetaRowTests(unittest.TestCase):
    """Rows of the NTFS metadata analysis ($MFT, then $UsnJrnl)."""

    def rows(self, specs: list[syn.MftSpec] | bytes, journal: bytes = b"") -> list[dict[str, object]]:
        blob = specs if isinstance(specs, bytes) else syn.build_mft(specs)
        return [row["details"] for row in run_ntfs_meta(blob, journal, "python")[1]]

    def test_size_is_the_unnamed_stream_not_the_name_record_or_another_stream(self) -> None:
        note = syn.MftSpec(
            1, names=[("note.txt", 3, ROOT)], nonresident_runlist=encode_runs([(100, 4)]), nonresident_name="hidden",
            extra_attribute=syn._resident(0x80, b"A" * 300, attribute_id=6),
        )
        (row,) = [row for row in self.rows([syn.MftSpec(0), note]) if row.get("name") == "note.txt"]
        self.assertEqual(row["size"], 300)

    def test_content_repeating_the_record_signature_does_not_hide_later_records(self) -> None:
        specs = [
            syn.MftSpec(number, names=[(f"f{number}.txt", 1, ROOT)], resident_data=b"FILE" * 160 if number < 40 else b"x")
            for number in range(100)
        ]
        self.assertEqual([row["entry_number"] for row in self.rows(specs) if row["source"] == "mft"], list(range(100)))

    def test_journal_path_is_not_that_of_a_later_owner_of_the_folder_record(self) -> None:
        specs = [
            syn.MftSpec(5, sequence=5, directory=True, names=[(".", 3, ROOT)]),
            syn.MftSpec(41, sequence=9, directory=True, names=[("System32", 3, ROOT)]),
            syn.MftSpec(42, sequence=4, directory=True, in_use=False, names=[("deleted", 3, ROOT)]),
        ]
        journal = b"".join(
            syn.usn_v2(name, 0x100, syn.reference(70, 1), parent, index * 1000, syn.ticks(index))
            for index, (name, parent) in enumerate(
                [("old.exe", syn.reference(41, 3)), ("new.dll", syn.reference(41, 9)), ("gone.txt", syn.reference(42, 3))], start=1
            )
        )
        paths = {row["file_name"]: (row["path"], row["parent_path_status"]) for row in self.rows(specs, journal) if row["source"] == "usn"}
        self.assertEqual(paths, {
            "old.exe": ("old.exe", "parent-record-reused"),
            "new.dll": ("\\System32\\new.dll", "resolved"),
            "gone.txt": ("\\deleted\\gone.txt", "resolved"),
        })


if __name__ == "__main__":
    unittest.main()
