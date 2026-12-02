"""Case-preserving and link-target identities for synthetic carve sources."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import carving


class CarveDirectoryEntryTests(unittest.TestCase):
    def assert_refused(self, source, output):
        checkpoint = output / carving.CARVE_CHECKPOINT_NAME
        original = checkpoint.read_bytes()
        with self.assertRaisesRegex(carving.CarvingError, "cannot resume"):
            carving.run_bounded_carving(source, output, extract=True, resume=True)
        self.assertEqual(checkpoint.read_bytes(), original)
        audit = json.loads((output / carving.CARVE_RESUME_AUDIT).read_text(encoding="utf-8"))
        self.assertEqual(audit["event"], "resume-refused")

    def test_single_file_case_only_rename_with_original_argument(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "sample.bin"
            source.write_bytes(b"%PDF-1.4\nA\n%%EOF")
            output = root / "out"
            carving.run_bounded_carving(source, output, extract=True)
            # The old spelling still opens the renamed file on a case-insensitive volume.
            source.rename(root / "SAMPLE.BIN")
            self.assert_refused(source, output)

    def test_child_symlink_retargeted_to_hard_link_of_original(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "input"
            source.mkdir()
            first = root / "one.bin"
            first.write_bytes(b"%PDF-1.4\nA\n%%EOF")
            second = root / "two.bin"
            os.link(first, second)
            link = source / "source.bin"
            link.symlink_to(first)
            output = root / "out"
            carving.run_bounded_carving(source, output, extract=True)
            link.unlink()
            link.symlink_to(second)
            self.assertTrue(os.path.samefile(first, link))
            self.assert_refused(source, output)
