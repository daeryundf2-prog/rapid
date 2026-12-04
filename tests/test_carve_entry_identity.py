"""Case-preserving and link-target identities for synthetic carve sources."""

import contextlib
import errno
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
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
            source.rename(root / "SAMPLE.BIN")
            self.assert_refused(source, output)

    def test_single_file_cli_with_search_only_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            parent = root / "sources"
            parent.mkdir()
            source = parent / "sample.bin"
            pdf = b"%PDF-1.4\nA\n%%EOF"
            source.write_bytes(pdf)
            output = root / "out"
            args = ["carve", str(source), "--kind", "pdf", "--extract", "--output-dir", str(output), "--json"]
            scandir = os.scandir

            def search_only(path):
                if path == parent:
                    raise PermissionError(errno.EACCES, "directory listing denied", str(path))
                return scandir(path)

            with patch.object(os, "scandir", side_effect=search_only):
                for resume in (False, True):
                    with contextlib.redirect_stdout(io.StringIO()) as stdout:
                        self.assertEqual(main(args + (["--resume"] if resume else [])), 0)
                    report = json.loads(stdout.getvalue())
                    self.assertEqual(report["status"], "complete")
                    self.assertEqual(report["resume"]["resumed_from_checkpoint"], resume)
                    self.assertEqual(len(report["entries"]), 1)
                    self.assertEqual(Path(report["entries"][0]["extracted_path"]).read_bytes(), pdf)

                stamp = source.stat()
                source.write_bytes(pdf.replace(b"A", b"B"))
                os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refusal:
                    main([*args, "--resume"])
                self.assertEqual(refusal.exception.code, 2)
                audit = json.loads((output / carving.CARVE_RESUME_AUDIT).read_text(encoding="utf-8"))
                self.assertIn("input source changed", audit["reason"])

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
