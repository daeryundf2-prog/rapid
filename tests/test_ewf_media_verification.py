"""Media hash and completeness of EWF segment sets, read by libewf from files made by ``tests/ewf_writer.py``."""

from __future__ import annotations

import random
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.e01 import build_e01_segment_set_profile
from tests.ewf_writer import CHUNK, ewf_segments

# Nine whole chunks and a short last one.
MEDIA = random.Random(1).randbytes(CHUNK * 9 + 512 * 7)


class SegmentSetCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, segments: list[bytes], missing: tuple[int, ...] = ()) -> Path:
        for number, data in enumerate(segments, start=1):
            if number not in missing:
                (self.root / f"disk.E{number:02d}").write_bytes(data)
        return self.root / "disk.E01"


class SegmentSetProfileTests(SegmentSetCase):
    def test_absent_last_segment_is_noticed(self) -> None:
        """A segment that is not the last ends with a "next" section, the last one with "done"."""
        segments = ewf_segments(MEDIA, chunks_per_segment=3)
        whole = build_e01_segment_set_profile(self.write(segments))
        self.assertEqual((whole["contiguous"], whole["validation_status"]), (True, "sequence-contiguous"))
        (self.root / "disk.E04").unlink()
        cut = build_e01_segment_set_profile(self.root / "disk.E01")
        self.assertEqual((cut["contiguous"], cut["validation_status"], cut["segment_count"]), (False, "review-required", 3))
        self.assertIn("missing segment", " ".join(cut["warnings"]))


if __name__ == "__main__":
    unittest.main()
