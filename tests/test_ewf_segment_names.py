"""File names of EWF segment sets (libyal, Expert Witness Compression Format specification, 2.1 segment file extensions)."""

from __future__ import annotations

import string
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.browse import browse_directory
from rapidtriage.core.e01.segments import (
    build_e01_segment_set_profile,
    discover_e01_segments,
    ewf_segment_number,
)


def segment_names(first: str) -> list[str]:
    """E01 to E99, then EAA to EZZ, FAA to ZZZ; Ex01 to Ex99, then ExAA to ExZZ, EyAA to EzZZ."""
    letters = string.ascii_uppercase
    names = [f"{first}{number:02d}" for number in range(1, 100)]
    leading = letters[letters.index("E"):] if first == "E" else ("Ex", "Ey", "Ez")
    return names + [f"{lead}{a}{b}" for lead in leading for a in letters for b in letters]


class SegmentNameTests(unittest.TestCase):
    def test_numbers_continue_after_99(self) -> None:
        for first, total in (("E", 99 + 22 * 676), ("Ex", 99 + 3 * 676)):
            names = segment_names(first)
            self.assertEqual(len(names), total)
            for case in (str, str.lower, str.upper):
                with self.subTest(first=first, case=case.__name__):
                    wrong = [(name, number) for number, name in enumerate(names, start=1) if ewf_segment_number(Path(f"disk.{case(name)}")) != number]
                    self.assertEqual(wrong[:3], [])
        for name in ("disk.D01", "disk.E1", "disk.E001", "disk.EA1", "disk.DAA", "disk.EwAA", "disk"):
            with self.subTest(name):
                self.assertIsNone(ewf_segment_number(Path(name)))

    def test_set_of_more_than_99_segments(self) -> None:
        for first, signature in (("E", b"EVF\x09\r\n\xff\x00"), ("Ex", b"EVF2\r\n\x81\x00")):
            with self.subTest(first), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                names = [f"disk.{name}" for name in segment_names(first)[:130]]
                for name in names:
                    (root / name).write_bytes(signature + b"\x01")
                # WHY: beside the evidence image a report, a program and a picture have extensions of the same shape.
                for other in ("disk.TXT", "disk.EXE", "disk.JPG", "other.EAA"):
                    (root / other).write_bytes(b"not a segment")
                found = discover_e01_segments(root / names[0])
                self.assertEqual([path.name for path in found], names)
                self.assertEqual(build_e01_segment_set_profile(root / names[0])["segment_numbers"], list(range(1, 131)))
                (root / names[109]).unlink()
                profile = build_e01_segment_set_profile(root / names[0])
                self.assertEqual((profile["contiguous"], profile["segment_count"]), (False, 129))
                self.assertIn(names[109], " ".join(profile["warnings"]))
                candidates = {entry["name"] for entry in browse_directory(root)["entries"] if entry["evidence_candidate"]}
                self.assertNotIn("disk.EXE", candidates)


if __name__ == "__main__":
    unittest.main()
