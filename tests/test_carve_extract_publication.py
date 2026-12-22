"""Synthetic CLI-carve regressions at the extract publication boundary."""

import errno
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import carving


class ExtractPublicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "input"
        self.root.mkdir()
        self.output = self.root.parent / "output"
        self.a = self.root / "a.bin"
        self.a.write_bytes(b"%PDF-1.4\nA\n%%EOF")
        self.b = self.root / "b.bin"
        self.b.write_bytes(b"%PDF-1.4\nB\n%%EOF")

    def run_carve(self, *, resume=False):
        return carving.run_bounded_carving(self.root, self.output, kinds=["pdf"], extract=True, resume=resume)

    def interrupt_before_b(self):
        scan = carving._scan_source

        def stop(path, **kwargs):
            if path == self.b:
                raise KeyboardInterrupt
            return scan(path, **kwargs)

        with patch.object(carving.run, "_scan_source", side_effect=stop), self.assertRaises(KeyboardInterrupt):
            self.run_carve()

    def snapshot(self):
        return {p: p.read_bytes() for p in self.output.rglob("*")
                if p.is_file() and p.name != carving.CARVE_RESUME_AUDIT}

    def test_change_after_build_keeps_previous_extract_and_checkpoint(self):
        self.interrupt_before_b()
        before = self.snapshot()
        build = carving._build_candidate_entry

        def change(handle, **kwargs):
            result = build(handle, **kwargs)
            self.b.write_bytes(self.b.read_bytes() + b"!")
            return result

        with patch.object(carving.scan, "_build_candidate_entry", side_effect=change):
            with self.assertRaisesRegex(carving.CarvingError, "cannot resume"):
                self.run_carve(resume=True)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(json.loads((self.output / carving.CARVE_RESUME_AUDIT).read_text(encoding="utf-8"))["event"], "resume-refused")

    def test_published_batch_rolls_back_if_later_rename_fails(self):
        self.b.write_bytes(self.b.read_bytes() + b"\n%PDF-1.4\nC\n%%EOF")
        self.interrupt_before_b()
        previous = self.snapshot()
        replace = os.replace
        attempts = []

        def fail_second(src, dst):
            if Path(dst).parent == self.output / "carved":
                attempts.append(dst)
                if len(attempts) == 2:
                    raise OSError(errno.ENOSPC, "synthetic rename failure")
            return replace(src, dst)

        with patch.object(os, "replace", side_effect=fail_second):
            partial = self.run_carve(resume=True)
            self.assertEqual(partial["status"], "partial")
            self.assertEqual([row["path"] for row in partial["skipped"]], [str(self.b)])
            self.assertIn("synthetic rename failure", partial["skipped"][0]["reason"])
        self.assertEqual(len(attempts), 2)
        self.assertEqual(sorted((self.output / "carved").iterdir()),
                         sorted(p for p in previous if p.parent == self.output / "carved"))
        self.assertEqual(self.run_carve(resume=True)["summary"]["extracted_count"], 3)

    def test_corrupted_staged_candidate_cannot_be_published(self):
        self.interrupt_before_b()
        first = set((self.output / "carved").iterdir())
        build = carving._build_candidate_entry

        def corrupt(handle, **kwargs):
            result = build(handle, **kwargs)
            Path(result["extracted_path"]).write_bytes(b"synthetic truncation")
            return result

        with patch.object(carving.scan, "_build_candidate_entry", side_effect=corrupt):
            partial = self.run_carve(resume=True)
            self.assertEqual(partial["status"], "partial")
            self.assertEqual([row["path"] for row in partial["skipped"]], [str(self.b)])
            self.assertIn("failed verification", partial["skipped"][0]["reason"])
        self.assertEqual(set((self.output / "carved").iterdir()), first)
        self.assertEqual(self.run_carve(resume=True)["summary"]["extracted_count"], 2)

    def test_resume_refuses_missing_or_corrupted_completed_extract(self):
        report = self.run_carve()
        path = Path(report["entries"][0]["extracted_path"])
        original = path.read_bytes()
        for content in (None, b"X" * len(original)):
            with self.subTest(content=content):
                if content is None:
                    path.unlink()
                else:
                    path.write_bytes(content)
                before = self.snapshot()
                with self.assertRaisesRegex(carving.CarvingError, "extract"):
                    self.run_carve(resume=True)
                self.assertEqual(self.snapshot(), before)
        path.write_bytes(original)
        self.assertEqual(report["entries"], self.run_carve(resume=True)["entries"])

    def test_relocated_output_restores_verified_paths_in_report(self):
        first = self.run_carve()
        moved = self.output.with_name("moved-output")
        self.output.rename(moved)
        self.output = moved
        resumed = self.run_carve(resume=True)
        self.assertEqual(first["summary"], resumed["summary"])
        for entry in resumed["entries"]:
            path = Path(entry["extracted_path"])
            self.assertEqual(path.parent, moved / "carved")
            self.assertEqual(path.read_bytes(), Path(entry["source_path"]).read_bytes())
