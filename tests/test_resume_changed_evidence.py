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

    def listed(self, output: Path) -> list[str]:
        payload = json.loads((output / "rapidtriage-files.json").read_text(encoding="utf-8"))
        return sorted(row["relative_path"] for row in payload["candidates"])

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs POSIX permissions that bind the user")
    def test_a_file_that_became_unreadable_stays_listed_as_in_a_first_run(self) -> None:
        unreadable = self.docs / "a.txt"
        unreadable.write_text("invoice password a\n", encoding="utf-8")
        (self.docs / "b.txt").write_text("invoice b\n", encoding="utf-8")
        self.run_cli(self.out)
        later = unreadable.stat().st_mtime + 10
        os.utime(unreadable, (later, later))
        unreadable.chmod(0)
        self.addCleanup(unreadable.chmod, 0o644)
        self.run_cli(self.out, "--resume")
        self.run_cli(self.base / "fresh")
        self.assertEqual(self.listed(self.out), ["Users/u/Documents/a.txt", "Users/u/Documents/b.txt"])
        self.assertEqual(self.listed(self.out), self.listed(self.base / "fresh"))
        delta = json.loads((self.out / "rapidtriage-run-evidence-delta.json").read_text(encoding="utf-8"))["delta"]
        self.assertIn("1 added or changed file(s) could not be copied for the delta (copy-failed 1); full recollection", delta["blockers"])

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs POSIX permissions that bind the user")
    def test_files_of_a_folder_that_became_unreadable_are_not_called_removed(self) -> None:
        folder = self.docs / "sub"
        folder.mkdir()
        (self.docs / "a.txt").write_text("invoice a\n", encoding="utf-8")
        (folder / "s.txt").write_text("invoice s\n", encoding="utf-8")
        self.run_cli(self.out)
        folder.chmod(0)
        self.addCleanup(folder.chmod, 0o755)
        self.run_cli(self.out, "--resume")
        delta = json.loads((self.out / "rapidtriage-run-evidence-delta.json").read_text(encoding="utf-8"))["delta"]
        self.assertEqual(
            (delta["removed"], delta["unlisted"], delta["unlisted_directories"]),
            ([], ["Users/u/Documents/sub/s.txt"], ["Users/u/Documents/sub"]),
        )
        exclusions = json.loads((self.out / "rapidtriage-files.json").read_text(encoding="utf-8"))["file_exclusions"]
        self.assertEqual(exclusions["reasons"].get("directory-unreadable"), 1)


if __name__ == "__main__":
    unittest.main()
