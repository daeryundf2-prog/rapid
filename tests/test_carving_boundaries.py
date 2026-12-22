"""Ends of carved JPEG, GIF, PDF, SQLite and RAR candidates, against files made by other encoders."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.carving import carve_buffer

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
