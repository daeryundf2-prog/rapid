"""A --resume over evidence that changed since the last run: what it records, and that its folder still verifies."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from rapidtriage.cli import main
from rapidtriage.core.deliverable_verify import verify_deliverable


class ResumeChangedEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.evidence = self.base / "ev"
        self.docs = self.evidence / "Users" / "u" / "Documents"
        self.docs.mkdir(parents=True)
        self.out = self.base / "out"

    def run_cli(self, output: Path, *extra: str) -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = main(["run", str(self.evidence), "--mode", "fraud", "--output-dir", str(output), *extra])
        self.assertEqual(code, 0)

    def change(self, path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        later = path.stat().st_mtime + 10
        os.utime(path, (later, later))

    def test_the_folder_of_a_resume_that_recollected_a_file_verifies(self) -> None:
        (self.docs / "a.txt").write_text("invoice a\n", encoding="utf-8")
        (self.docs / "c.txt").write_text("c content\n", encoding="utf-8")
        self.run_cli(self.out)
        self.assertEqual(verify_deliverable(self.out)["verdict"], "passed")
        self.change(self.docs / "c.txt", "now invoice password\n")
        self.run_cli(self.out, "--resume")
        delta = json.loads((self.out / "rapidtriage-run-evidence-delta.json").read_text(encoding="utf-8"))["delta"]
        self.assertEqual(delta["changed"], ["Users/u/Documents/c.txt"])
        result = verify_deliverable(self.out)
        self.assertEqual(result["verdict"], "passed", [item for item in result["items"] if item["status"] != "pass"])


if __name__ == "__main__":
    unittest.main()
