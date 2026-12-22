"""Image headers inside RDP bitmap cache files.

BITMAPINFOHEADER / BITMAPV4HEADER / BITMAPV5HEADER ([MS-WMF] §2.2.2.3-2.2.2.5): size, signed width and height
(negative height = top-down rows), planes (always 1), bits per pixel. PNG IHDR and the BMP file header for comparison.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.remote_access import (
    scan_dib_candidates,
    scan_thumbnail_candidates,
)


def dib(width: int, height: int, bits: int = 32, *, size: int = 40, planes: int = 1) -> bytes:
    return struct.pack("<IiiHHI", size, width, height, planes, bits, 0).ljust(size, b"\x00")


class DibHeaderTests(unittest.TestCase):
    def test_header_fields_of_each_size(self) -> None:
        blob = b"\xaa" * 20 + dib(64, -64) + b"\xaa" * 8 + dib(320, 200, 24, size=108) + dib(16, 48, 8, size=124)
        self.assertEqual(
            [(row["offset"], row["width"], row["height"], row["bits_per_pixel"], row["signature"]) for row in scan_dib_candidates(blob, existing_offsets=set())],
            [(20, 64, -64, 32, "dib-header-40"), (68, 320, 200, 24, "dib-header-108"), (176, 16, 48, 8, "dib-header-124")],
        )

    def test_numbers_that_only_look_like_a_header_are_refused(self) -> None:
        cases = {
            "two planes": dib(64, 64, planes=2),
            "bit depth": dib(64, 64, 15),
            "zero width": dib(0, 64),
            "zero height": dib(64, 0),
            "oversized": dib(64, 10_001),
            "header size": dib(64, 64, size=44),
        }
        for name, header in cases.items():
            with self.subTest(name=name):
                self.assertEqual(scan_dib_candidates(header + b"\x00" * 32, existing_offsets=set()), [])

    def test_header_cut_at_the_end_of_the_file(self) -> None:
        blob = b"\xaa" * 8 + dib(64, 64)[:14]
        self.assertEqual(scan_dib_candidates(blob, existing_offsets=set()), [])


class CacheFileTests(unittest.TestCase):
    def scan(self, blob: bytes) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Cache0000.bin"
            path.write_bytes(blob)
            return scan_thumbnail_candidates(path)

    def test_png_and_bmp_dimensions_and_offsets(self) -> None:
        png = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 640, 480) + b"\x08\x06\x00\x00\x00"
        bmp = b"BM" + struct.pack("<IHHI", 54 + 64, 0, 0, 54) + dib(4, -4)
        blob = b"\x11" * 12 + png + b"\x11" * 3 + bmp + b"\x00" * 64
        found = {row["type"]: (row["offset"], row["width"], row["height"]) for row in self.scan(blob)}
        self.assertEqual(found["png"], (12, 640, 480))
        self.assertEqual(found["bmp"], (12 + len(png) + 3, 4, -4))

    def test_signature_cut_before_its_dimensions_has_none(self) -> None:
        (candidate,) = self.scan(b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + b"\x00\x00\x02")
        self.assertEqual((candidate["type"], candidate["offset"]), ("png", 0))
        self.assertNotIn("width", candidate)


if __name__ == "__main__":
    unittest.main()
