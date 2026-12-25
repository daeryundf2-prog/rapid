"""R4-1: native acceleration bridge tests.

Covers the PyO3 extension (when built), the pure-Python fallback scanner, and
result parity between the two paths on a synthetic EVTX blob.
"""
from __future__ import annotations

import json
import struct
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from rapidtriage.core import native_accel

FILE_HEADER = 4096
CHUNK = 65536


def _write_sample_evtx(path: Path) -> None:
    blob = bytearray(FILE_HEADER + CHUNK)
    blob[0:8] = native_accel.EVTX_FILE_SIGNATURE
    struct.pack_into("<Q", blob, 24, 3)
    chunk = FILE_HEADER
    blob[chunk : chunk + 8] = native_accel.EVTX_CHUNK_SIGNATURE
    struct.pack_into("<Q", blob, chunk + 8, 1)
    struct.pack_into("<Q", blob, chunk + 16, 2)
    struct.pack_into("<I", blob, chunk + 44, 2048)
    rec = chunk + 64
    blob[rec : rec + 4] = native_accel.EVTX_RECORD_MAGIC
    struct.pack_into("<I", blob, rec + 4, 48)
    struct.pack_into("<Q", blob, rec + 8, 7)
    struct.pack_into("<Q", blob, rec + 16, 0xDEADBEEF)
    struct.pack_into("<I", blob, rec + 44, 48)
    # slack record beyond free_space_offset
    rec2 = chunk + 4096
    blob[rec2 : rec2 + 4] = native_accel.EVTX_RECORD_MAGIC
    struct.pack_into("<I", blob, rec2 + 4, 48)
    struct.pack_into("<Q", blob, rec2 + 8, 9)
    struct.pack_into("<Q", blob, rec2 + 16, 0xCAFE)
    struct.pack_into("<I", blob, rec2 + 44, 48)
    path.write_bytes(bytes(blob))


def _write_two_live_records_evtx(path: Path) -> None:
    """Chunk laid out per the EVTX chunk header spec (libyal libevtx,
    "Windows XML Event Log (EVTX) format", section "Chunk header"):
    offset 40 header size (128), 44 last event record offset,
    48 free space offset, 52 event records CRC32. Two live records, then a
    slack record past the free-space offset."""
    blob = bytearray(FILE_HEADER + CHUNK)
    blob[0:8] = native_accel.EVTX_FILE_SIGNATURE
    struct.pack_into("<Q", blob, 24, 3)
    chunk = FILE_HEADER
    blob[chunk : chunk + 8] = native_accel.EVTX_CHUNK_SIGNATURE
    struct.pack_into("<QQQQ", blob, chunk + 8, 1, 2, 1, 2)
    struct.pack_into("<III", blob, chunk + 40, 128, 576, 640)
    for relative, record_id in ((512, 1), (576, 2), (1024, 9)):
        rec = chunk + relative
        blob[rec : rec + 4] = native_accel.EVTX_RECORD_MAGIC
        struct.pack_into("<IQQ", blob, rec + 4, 64, record_id, 0xDEAD0000 + record_id)
        struct.pack_into("<I", blob, rec + 60, 64)
    path.write_bytes(bytes(blob))


class NativeAccelTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.evtx = Path(self._tmp.name) / "sample.evtx"
        _write_sample_evtx(self.evtx)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_python_fallback_scans_chunk_and_records(self) -> None:
        result = native_accel._scan_evtx_python(self.evtx, 1024)
        self.assertTrue(result["file_header"]["signature_valid"])
        self.assertEqual(result["file_header"]["next_record_identifier"], 3)
        self.assertEqual(len(result["chunks"]), 1)
        self.assertEqual(len(result["records"]), 2)
        allocated, slack = result["records"]
        self.assertEqual(allocated["record_id"], 7)
        self.assertEqual(allocated["timestamp_filetime"], 0xDEADBEEF)
        self.assertEqual(allocated["allocation_status"], "allocated")
        self.assertEqual(slack["record_id"], 9)
        self.assertEqual(slack["allocation_status"], "slack")
        self.assertTrue(allocated["trailing_size_valid"])

    def test_extension_and_fallback_parity(self) -> None:
        if native_accel.extension() is None:
            self.skipTest("rapidcore_native extension not built")
        native = json.loads(native_accel.extension().scan_evtx(str(self.evtx), 1024))
        fallback = native_accel._scan_evtx_python(self.evtx, 1024)
        self.assertEqual(native["file_header"], fallback["file_header"])
        self.assertEqual(native["chunks"], fallback["chunks"])
        self.assertEqual(native["records"], fallback["records"])
        self.assertFalse(native["truncated"])

    def test_truncation_flag_on_bounded_scan(self) -> None:
        result = native_accel._scan_evtx_python(self.evtx, 1)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["records"]), 1)

    def test_short_file_returns_empty_scan(self) -> None:
        tiny = Path(self._tmp.name) / "tiny.evtx"
        tiny.write_bytes(b"tiny")
        result = native_accel._scan_evtx_python(tiny, 1024)
        self.assertEqual(result["chunks"], [])
        self.assertEqual(result["records"], [])

    def test_last_live_record_of_chunk_is_allocated(self) -> None:
        path = Path(self._tmp.name) / "two-live.evtx"
        _write_two_live_records_evtx(path)
        scans = [native_accel._scan_evtx_python(path, 1024)]
        if native_accel.extension() is not None:
            scans.append(json.loads(native_accel.extension().scan_evtx(str(path), 1024)))
        for result in scans:
            chunk = result["chunks"][0]
            self.assertEqual((chunk["last_record_offset"], chunk["free_space_offset"]), (576, 640))
            statuses = [(record["record_id"], record["allocation_status"]) for record in result["records"]]
            self.assertEqual(statuses, [(1, "allocated"), (2, "allocated"), (9, "slack")])


if __name__ == "__main__":
    unittest.main()
