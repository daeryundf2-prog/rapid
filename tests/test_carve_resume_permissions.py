"""Carve resume across directory permission changes on synthetic inputs."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from rapidtriage.cli import main


@unittest.skipUnless(os.name == "posix" and os.geteuid() != 0, "requires enforced POSIX permissions")
class CarveResumePermissionTests(unittest.TestCase):
    pdf = b"%PDF-1.4\nsynthetic\n%%EOF"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "input"
        self.sub = self.root / "sub"
        self.sub.mkdir(parents=True)
        self.addCleanup(self.sub.chmod, 0o700)
        (self.root / "visible.bin").write_bytes(self.pdf)

    def cli(self, args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            try:
                return main(args)
            except SystemExit as exc:
                return exc.code

    def run_case(self, *flags, dest="out"):
        return self.cli(["run", str(self.root), "--mode", "recovery", "--carve",
                         "--output-dir", str(self.base / dest), *flags])

    def count(self, dest="out"):
        report = self.base / dest / "carving/rapidtriage-carve.json"
        return json.loads(report.read_bytes())["summary"]["candidate_count"]

    def test_listing_failure_does_not_reopen_a_known_directory(self):
        self.assertEqual(self.run_case(), 0)
        self.assertEqual(self.run_case(dest="control"), 0)
        self.sub.chmod(0o111)
        self.assertEqual(self.run_case("--resume"), 1)
        self.sub.chmod(0o700)
        (self.sub / "late.bin").write_bytes(self.pdf)
        self.assertEqual((self.run_case("--resume", dest="control"), self.count("control")), (2, 1))
        self.assertEqual((self.run_case("--resume"), self.count()), (2, 1))
