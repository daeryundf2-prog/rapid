"""The attributes of an evidence file are the same after a run kept them packed."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import files
from rapidtriage.core.files.packed_stat import PackedStat, packed_stat


class PackedStatTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "folder").mkdir()
        (self.root / "folder" / "memo.txt").write_bytes(b"synthetic")
        os.utime(self.root / "folder" / "memo.txt", ns=(1_500_000_000_123_456_700, 1_400_000_000_765_432_100))

    def test_every_field_comes_back(self) -> None:
        for path in (self.root, self.root / "folder", self.root / "folder" / "memo.txt"):
            info = os.lstat(path)
            packed = packed_stat(info)
            self.assertIsInstance(packed, PackedStat)
            self.assertEqual(packed.unpacked().__reduce__(), info.__reduce__())  # type: ignore[union-attr]

    def test_a_field_that_does_not_fit_leaves_the_result_as_it_is(self) -> None:
        shown, added = os.lstat(self.root).__reduce__()[1]  # type: ignore[misc]
        wide = os.stat_result((shown[0], 1 << 100, *shown[2:]), added)
        self.assertIs(packed_stat(wide), wide)

    def test_a_released_run_lists_the_evidence_again(self) -> None:
        def listing() -> list[tuple[str, int]]:
            return [(str(path), path.stat().st_size) for path in files.iter_evidence_paths(self.root)]

        files.enable_evidence_path_cache()
        try:
            first = listing()
            self.assertIsNotNone(files._EVIDENCE_STAT_MEMO)
            files.release_evidence_listings()
            self.assertEqual((files._EVIDENCE_STAT_MEMO, files._EVIDENCE_PATH_CACHE), ({}, {}))
            self.assertEqual(listing(), first)
        finally:
            files.disable_evidence_path_cache()


if __name__ == "__main__":
    unittest.main()
