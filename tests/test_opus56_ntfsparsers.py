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
from rapidtriage.core.ntfs_indx import NODE_HEADER_OFFSET, parse_indx_blob
from rapidtriage.core.ntfs_logfile import (
    LogFileScan,
    file_name_candidates,
    iter_logfile_rows,
)
from rapidtriage.core.ntfs_unalloc import (
    NtfsUnallocError,
    _read_bitmap_native,
    iter_unallocated_chunks,
    open_unallocated_image,
)
from tests import ntfs_r3_fixtures as fx
from tests import ntfs_synthetic as syn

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

    def test_copied_spanning_record_without_its_home_page_is_counted_unresolved(self) -> None:
        data, lsn, _rest = self.spanning()
        span_start = fx.DATA_OFFSET + 8 * (lsn - fx.lsn_for(self.SPAN_HOME + fx.DATA_OFFSET))
        for next_record in (fx.PAGE, span_start):
            with self.subTest(next_record=next_record):
                copy = log_page(data, next_record, lsn, copy_of=self.SPAN_HOME)
                rows, scan = self.parse(self.RESTART + copy + self.EMPTY * 3)
                self.assertEqual([row.get("spanning_reassembled") for row in rows], [None, False])
                self.assertEqual(scan.unresolved_spanning_records, 1)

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


if __name__ == "__main__":
    unittest.main()
