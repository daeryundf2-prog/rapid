"""Readers that search a memory-mapped file must survive a file ending on a page boundary.

``mmap.find`` of CPython 3.11.0-3.11.4 reads one byte past the searched range (gh-105235). When the
range ends with the map, the file size is a multiple of the page size and the last byte equals the last
byte of the needle, that byte is unmapped and the process dies, so every reader runs in a child process.
"""

from __future__ import annotations

import json
import mmap
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts._shared import find_bytes
from tests.evtx_engine_corpus import CHUNK_SIZE, file_bytes
from tests.test_legacy_evt import bounds, sample_record

REPO_ROOT = Path(__file__).resolve().parents[1]
# WHY: evidence whose byte length fills the last mapped page leaves no readable byte after it, where an over-read faults.
FILE_SIZE = 5 * 4096

CHILD = """
import json, sys
from pathlib import Path

reader, path = sys.argv[1], Path(sys.argv[2])
if reader == "evtx":
    from rapidtriage.artifacts.windows.eventlog import collect_native_evtx_events
    result = [
        [row.artifact_type, *(row.details[f"evtx_{key}"] for key in ("record_offset", "declared_size", "available_size"))]
        for row in collect_native_evtx_events(path)
    ]
elif reader == "evt":
    from rapidtriage.artifacts.windows.eventlog.exports import collect_legacy_evt
    result = [row.details.get("record_id") or row.details["native_parse_status"] for row in collect_legacy_evt(path)]
elif reader == "pdf":
    from rapidtriage.artifacts.generic.pdf import pdf_document_profile
    result = pdf_document_profile(path)["properties"]
else:
    from rapidtriage.artifacts.media.structure import scan_image_structure
    result = scan_image_structure(path)["structure_status"]
print(json.dumps(result))
"""


def evtx_with_damaged_last_record() -> bytes:
    """A 64 KiB slot without a chunk header whose only record claims 5000 bytes, 100 bytes before the end."""
    slot = bytearray(CHUNK_SIZE)
    struct.pack_into("<4sIQQ", slot, CHUNK_SIZE - 100, b"**\0\0", 5000, 7, 1)
    return file_bytes([bytes(slot)])


def dirty_evt() -> bytes:
    record = sample_record(4)
    header, _ = bounds(48, 48, 1, 0, dirty=True)
    _, eof = bounds(48, 48 + len(record), 5, 4)
    return (header + record + eof).ljust(FILE_SIZE - 1, b"\0") + b"\x44"


def pdf_with_unterminated_info() -> bytes:
    head = b"%PDF-1.4\ntrailer << /Info 1 0 R >>\n1 0 obj\n<< /Title (Kept) >>\n"
    return head.ljust(FILE_SIZE - 1, b"e") + b"j"


def jpeg_without_end(padding: int) -> bytes:
    head = b"\xff\xd8\xff\xda\x00\x02" + b"\0" * padding
    return head.ljust(FILE_SIZE, b"\xd9")


def heic_without_exif() -> bytes:
    return (struct.pack(">I", 20) + b"ftypheic\0\0\0\0mif1").ljust(FILE_SIZE, b"\0")


class MappedReaderTests(unittest.TestCase):
    def read(self, reader: str, blob: bytes) -> object:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.bin"
            path.write_bytes(blob)
            child = subprocess.run(
                [sys.executable, "-c", CHILD, reader, str(path)], cwd=REPO_ROOT, capture_output=True, text=True, timeout=120
            )
        self.assertEqual(child.returncode, 0, f"{reader}: exit {child.returncode & 0xFFFFFFFF:#x} {child.stderr[-600:]}")
        return json.loads(child.stdout)

    def test_evtx_with_preallocated_empty_chunk(self) -> None:
        self.assertEqual(self.read("evtx", file_bytes([bytes(CHUNK_SIZE)])), [])

    def test_evtx_record_running_past_the_file_end(self) -> None:
        self.assertEqual(
            self.read("evtx", evtx_with_damaged_last_record()),
            [["eventlog-record-candidate", 4096 + CHUNK_SIZE - 100, 5000, 100]],
        )

    def test_evt_with_dirty_header(self) -> None:
        self.assertEqual(self.read("evt", dirty_evt()), ["4", "complete-active-record-walk"])

    def test_pdf_with_unterminated_object(self) -> None:
        self.assertEqual(self.read("pdf", pdf_with_unterminated_info()), {"Title": "Kept"})

    def test_images_without_the_searched_marker(self) -> None:
        for padding in (0, 1):
            with self.subTest(format="jpeg", padding=padding):
                self.assertEqual(self.read("image", jpeg_without_end(padding)), "eoi-missing")
        with self.subTest(format="heic"):
            self.assertIsInstance(self.read("image", heic_without_exif()), str)


class FindBytesTests(unittest.TestCase):
    def test_equals_bytes_find_for_every_range(self) -> None:
        for blob in (b"abab", b"xxab", b"ab", b"a", b"aabaab"):
            with tempfile.TemporaryFile() as handle:
                handle.write(blob)
                handle.flush()
                with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                    for needle in (b"ab", b"b", b"aab", b"abc"):
                        for start in range(len(blob) + 3):
                            for end in (None, *range(len(blob) + 3)):
                                self.assertEqual(
                                    find_bytes(mapped, needle, start, end),
                                    blob.find(needle, start, end),
                                    (blob, needle, start, end),
                                )
        self.assertEqual(find_bytes(b"", b"ab"), -1)


if __name__ == "__main__":
    unittest.main()
