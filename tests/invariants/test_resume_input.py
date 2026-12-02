"""A checkpoint may only lend its completed rows to the input that produced them."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import carving


class ResumeInputContract(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.output = base / "checkpoint"
        self.original = base / "original"
        self.other = base / "replacement"
        for root, prefix in ((self.original, "A"), (self.other, "B")):
            root.mkdir()
            for index in (1, 2):
                (root / f"{index}.bin").write_bytes(f"%PDF-1.4\n{prefix}{index}\n%%EOF".encode("ascii"))

        scan = carving._scan_source

        def stop_at_second(path, **options):
            if path.name == "2.bin":
                raise StopBeforeSecondSource
            return scan(path, **options)

        with patch.object(carving, "_scan_source", stop_at_second), self.assertRaises(StopBeforeSecondSource):
            self.scan(self.original)
        checkpoint = json.loads((self.output / carving.CARVE_CHECKPOINT_NAME).read_text(encoding="utf-8"))
        self.assertEqual([entry["sha256"] for entry in checkpoint["entries"]], self.digests(self.original)[:1])

        control = base / "same-input"
        shutil.copytree(self.output, control)
        resumed = carving.run_bounded_carving(self.original, control, kinds=["pdf"], max_scan_bytes=128, resume=True)
        self.assertTrue(resumed["resume"]["resumed_from_checkpoint"])
        self.assertEqual([entry["sha256"] for entry in resumed["entries"]], self.digests(self.original))

        # Run the challenged operation outside expectedFailure. A parser crash is an error.
        try:
            self.other_result = self.scan(self.other, resume=True)
        except carving.CarvingError as error:
            self.assertIn("input root", str(error).lower())
            self.other_result = None

    def scan(self, root, *, resume=False):
        return carving.run_bounded_carving(root, self.output, kinds=["pdf"], max_scan_bytes=128, resume=resume)

    @staticmethod
    def digests(root):
        return [hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(root.glob("*.bin"))]

    @unittest.expectedFailure
    def test_partial_checkpoint_rejects_foreign_input_pr227(self):
        self.assertIsNone(self.other_result, "a run on B accepted a partial checkpoint from A")


class StopBeforeSecondSource(Exception):
    """Interrupt before the second source without taking the recoverable I/O-error branch."""
