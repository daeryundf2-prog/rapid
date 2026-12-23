"""A carved match states the allocation of the file it lies in, not "unallocated" by default.

The Sleuth Kit separates the two: a file system layer block is allocated or not (``blkls`` lists the free ones), and
``fls`` marks a deleted name with ``*``. A picture embedded in a document is allocated data.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.fs_tree import special_kind
from rapidtriage.core.carving import run_bounded_carving
from rapidtriage.core.extraction_failures import E01_STAGE_STATUS_NAME
from rapidtriage.core.extraction_failures.recovery import run_extraction_gap_recovery
from tests.test_rapidtriage_extraction_gaps import fls_row

PNG = b"\x89PNG\r\n\x1a\n" + bytes(40) + b"IEND\xaeB`\x82"
DOCUMENT = b"report text " * 20 + PNG + b" more text"


class CarvedAllocationTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def carve(self, root: Path, *names: str) -> dict[str, str]:
        for name in names:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(DOCUMENT)
        payload = run_bounded_carving(root, self.base / "carve", kinds=["png"])
        return {Path(row["source_path"]).relative_to(root).as_posix(): row["recovery"]["deletion_state"] for row in payload["entries"]}

    def test_a_folder_does_not_say_what_was_allocated(self) -> None:
        self.assertEqual(
            self.carve(self.base / "case", "report.doc", "disk.dd", "c-blkls.bin", "volume.unalloc"),
            {"report.doc": "unknown", "disk.dd": "unknown", "c-blkls.bin": "unallocated-candidate", "volume.unalloc": "unallocated-candidate"},
        )

    def test_native_extraction_separates_allocated_files_from_deleted_records(self) -> None:
        root = self.base / "_e01" / "fs"
        root.mkdir(parents=True)
        (root.parent / E01_STAGE_STATUS_NAME).write_text(json.dumps({"mount_strategy": "python-native-ewf"}), encoding="utf-8")
        self.assertEqual(
            self.carve(root, "Users/report.doc", "_deleted_mft/77-old.doc"),
            {"Users/report.doc": "allocated", "_deleted_mft/77-old.doc": "deleted"},
        )

    def test_sleuth_kit_extraction_knows_its_allocated_files(self) -> None:
        """tsk_recover -e writes deleted files beside the allocated ones, so a file without an allocated name stays unknown."""
        root = self.base / "_e01" / "fs"
        (root / "Users").mkdir(parents=True)
        for name in ("report.doc", "old.doc", "extra.doc"):
            (root / "Users" / name).write_bytes(DOCUMENT)
        (root.parent / E01_STAGE_STATUS_NAME).write_text(json.dumps({"mount_strategy": "sleuthkit-direct-ewf"}), encoding="utf-8")
        listing = fls_row("r/r 64-128-1", "Users/report.doc", len(DOCUMENT)) + fls_row("r/r * 65-128-1", "Users/old.doc", len(DOCUMENT))

        def runner(command: list[str], dest: Path) -> subprocess.CompletedProcess[bytes]:
            Path(dest).write_bytes(listing)
            return subprocess.CompletedProcess(command, 0, b"", b"")

        run_extraction_gap_recovery(stage=root.parent, extract_dir=root, image="x", offset_sector=0, stream_runner=runner)
        self.assertEqual(self.carve(root), {"Users/report.doc": "allocated", "Users/old.doc": "unknown", "Users/extra.doc": "unknown"})

    def test_file_tree_puts_only_free_space_under_unallocated(self) -> None:
        for state, expected in (("unallocated-candidate", "unallocated"), (None, "unallocated"), ("allocated", None), ("unknown", None)):
            with self.subTest(state=state):
                self.assertEqual(special_kind({"recovery": {"candidate_kind": "carved", "deletion_state": state}}), expected)


if __name__ == "__main__":
    unittest.main()
