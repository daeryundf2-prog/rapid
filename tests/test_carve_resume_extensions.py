"""Synthetic extension-filtered carve checkpoints and their v3 predecessors."""

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import carving


class CarveResumeExtensionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "input"
        self.root.mkdir()
        self.source = self.root / "a.bin"
        self.pdf = b"%PDF-1.4\nA\n%%EOF"
        self.source.write_bytes(self.pdf)
        self.excluded = self.root / "ignored.txt"
        self.excluded.write_bytes(b"x")
        self.out = self.root.parent / "out"
        self.checkpoint = self.out / carving.CARVE_CHECKPOINT_NAME

    def carve(self, *, resume=False):
        return carving.run_bounded_carving(
            self.root, self.out, kinds=["pdf"], extensions=[".bin"], extract=True, resume=resume,
        )

    def test_only_matching_sources_are_checkpointed(self):
        first = self.carve()
        self.assertEqual(json.loads(self.checkpoint.read_bytes())["completed_sources"], ["a.bin"])
        self.excluded.unlink()
        resumed = self.carve(resume=True)
        self.assertEqual(resumed["entries"], first["entries"])
        self.assertEqual(resumed["summary"], first["summary"])

    def test_v3_excluded_completion_can_disappear_but_matching_source_cannot(self):
        first = self.carve()
        state = json.loads(self.checkpoint.read_bytes())
        state["completed_sources"] = ["a.bin", "ignored.txt"]
        self.checkpoint.write_text(json.dumps(state), encoding="utf-8")
        self.excluded.unlink()
        resumed = self.carve(resume=True)
        self.assertTrue(resumed["resume"]["resumed_from_checkpoint"])
        self.assertEqual(resumed["resume"]["completed_source_count"], 1)
        self.assertEqual(resumed["entries"], first["entries"])
        self.assertEqual(resumed["summary"], first["summary"])
        extract = Path(resumed["entries"][0]["extracted_path"])
        self.assertEqual(extract.read_bytes(), self.pdf)
        checkpoint_bytes = self.checkpoint.read_bytes()
        self.source.unlink()
        with self.assertRaisesRegex(carving.CarvingError, "input source changed"):
            self.carve(resume=True)
        self.assertEqual(self.checkpoint.read_bytes(), checkpoint_bytes)
        self.assertEqual(extract.read_bytes(), self.pdf)

    def test_legacy_completion_must_be_an_excluded_source_key(self):
        self.carve()
        state = json.loads(self.checkpoint.read_bytes())
        for invalid_key in ("missing.BIN", "../outside.txt", "bad\x00.txt", str(self.excluded), "."):
            with self.subTest(key=invalid_key):
                state["completed_sources"] = ["a.bin", invalid_key]
                self.checkpoint.write_text(json.dumps(state), encoding="utf-8")
                with self.assertRaisesRegex(carving.CarvingError, "invalid carve checkpoint progress"):
                    self.carve(resume=True)
