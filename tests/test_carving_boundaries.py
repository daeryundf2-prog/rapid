"""Ends of carved JPEG, GIF, PDF, SQLite and RAR candidates, against files made by other encoders."""

from __future__ import annotations

import io
import random
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.carving import carve_buffer

try:
    from PIL import Image
except ImportError:  # pragma: no cover - optional dependency
    Image = None

SLACK = b"\xe5" * 300


def carve(data: bytes, kind: str) -> list[tuple[int, int, str]]:
    """``(start, end, status)`` of the candidates of one kind."""
    with tempfile.TemporaryDirectory() as temp:
        entries = carve_buffer(
            data, source_path=Path("unallocated.bin"), output_dir=Path(temp), extract=False,
            max_carve_bytes=1 << 24, remaining=50,
        )
    return [(entry["offset"], entry["end_offset"], entry["status"]) for entry in entries if entry["kind"] == kind]


class RarTests(unittest.TestCase):
    def test_rar4_and_rar5_markers(self) -> None:
        """RAR technote: marker 52 61 72 21 1A 07 00 (RAR 1.5 to 4) then CRC, type 0x73 of the archive header; RAR 5 ends in 01 00."""
        for name, header in (("rar4", "526172211a0700cf907300000d00000000000000"), ("rar5", "526172211a070100f3e1826e0b01")):
            with self.subTest(name):
                data = bytes.fromhex(header) + SLACK
                self.assertEqual(carve(data, "rar"), [(0, len(data), "bounded-header-candidate")])
        self.assertEqual(carve(bytes.fromhex("526172211a0702") + SLACK, "rar"), [(0, 0, "false-positive-rejected")])


def noise_image(mode: str = "RGB", size: tuple[int, int] = (64, 64)):
    return Image.frombytes(mode, size, random.Random(3).randbytes(size[0] * size[1] * len(mode)))


@unittest.skipIf(Image is None, "Pillow is not installed")
class GifTests(unittest.TestCase):
    """GIF89a specification: the trailer 0x3B ends the block stream; the same byte is ordinary data elsewhere."""

    def gif(self) -> bytes:
        out = io.BytesIO()
        frames = [noise_image(), noise_image("RGB", (64, 64)).transpose(Image.Transpose.ROTATE_90)]
        frames[0].save(out, "GIF", save_all=True, append_images=frames[1:], comment=b"a;b")
        return out.getvalue()

    def test_image_ends_at_the_trailer_block(self) -> None:
        data = self.gif()
        self.assertGreater(data.count(b"\x3b"), 3)
        self.assertEqual(carve(data + SLACK, "gif"), [(0, len(data), "footer-validated")])

    def test_cut_and_damaged_images_do_not_claim_a_footer(self) -> None:
        data = self.gif()
        self.assertEqual(carve(data[:4000], "gif"), [(0, 4000, "bounded-no-footer")])
        self.assertEqual(carve(data[:-1] + SLACK, "gif"), [(0, len(data) - 1, "bounded-no-footer")])

    def test_text_that_names_the_format_is_rejected(self) -> None:
        self.assertEqual(carve(b"GIF89a or image/png; other text" + SLACK, "gif"), [(0, 0, "false-positive-rejected")])
