"""Past the 1,000-entry collision report, an existing-file row still points to its own renamed copy."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.e01_native.ntfs_existing import _ExistingFiles, _Place
from rapidtriage.core.e01_native.output_names import OUTPUT_NAME_COLLISION_REPORT_LIMIT


def _capped_report() -> list[dict[str, object]]:
    return [
        {"status": "renamed", "mft_segment": 1000 + index, "source_path": f"Other/f{index}", "output_path": f"Other/f{index}~mft{1000 + index}"}
        for index in range(OUTPUT_NAME_COLLISION_REPORT_LIMIT)
    ]


class CappedCollisionReportTests(unittest.TestCase):
    def test_literal_tagged_name_is_not_a_rename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "report.txt").write_bytes(b"first")
            (root / "report~mft24.txt").write_bytes(b"second")
            mapping = {(26, "a?.txt"): "a_~mft26.txt"}
            existing = _ExistingFiles(lambda _row: None, _capped_report(), root, mapping)
            parent = _Place("", "")
            self.assertEqual(existing._below(parent, 24, "report.txt").output, "report.txt")
            self.assertEqual(existing._below(parent, 25, "report~mft24.txt").output, "report~mft24.txt")
            self.assertEqual(existing._below(parent, 26, "a?.txt").output, "a_~mft26.txt")

    def test_record_renamed_after_the_report_cap_gets_its_tagged_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "Users").mkdir()
            (root / "Users" / "report.pdf").write_bytes(b"first record")
            (root / "Users" / "report~mft40.pdf").write_bytes(b"second record")
            existing = _ExistingFiles(lambda _row: None, _capped_report(), root)

            renamed = existing._below(_Place("Users", "Users"), 40, "report.pdf")
            plain = existing._below(_Place("Users", "Users"), 39, "report.pdf")

        self.assertEqual(renamed, _Place("Users/report.pdf", "Users/report~mft40.pdf"))
        self.assertEqual(plain, _Place("Users/report.pdf", "Users/report.pdf"))


if __name__ == "__main__":
    unittest.main()
