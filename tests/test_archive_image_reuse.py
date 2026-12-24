"""A second image extracted into the same output folder brings only its own files."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.archive_image import (
    default_runner,
    extract_archive_image_to_directory,
)


class ArchiveImageReuseTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)

    def extract(self, name: str, files: dict[str, str]):
        image = self.base / name
        image.write_bytes(b"iso")

        def runner(command):
            if command[1] == "x":
                for relative, text in files.items():
                    path = Path(command[3][2:]) / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding="utf-8")
                (Path(command[3][2:]) / "docs").chmod(0o555)
            return subprocess.CompletedProcess(command, 0, "", "")

        return extract_archive_image_to_directory(
            image, self.base / "stage", runner=runner, tool_resolver=lambda tool: tool if tool == "7z" else None
        )

    def test_files_of_the_first_image_are_not_reported_for_the_second(self) -> None:
        first = self.extract("a.iso", {"docs/only-in-a.txt": "a", "docs/both.txt": "a"})
        self.assertEqual(len(first.warnings), 1)

        second = self.extract("b.iso", {"docs/both.txt": "b"})

        self.assertEqual(second.extract_dir, first.extract_dir)
        files = {path.relative_to(second.extract_dir).as_posix(): path.read_text(encoding="utf-8") for path in second.extract_dir.rglob("*.txt")}
        self.assertEqual(files, {"docs/both.txt": "b"})
        self.assertIn("earlier extraction", second.warnings[-1])
        self.assertEqual([path.name for path in second.stage_dir.iterdir()], ["filesystem"])
        (second.extract_dir / "docs").chmod(0o755)

    def test_tool_output_that_is_not_utf8_is_still_read(self) -> None:
        result = default_runner([sys.executable, "-c", "import sys; sys.stderr.buffer.write(bytes([255]) + b' damaged.txt')"])
        self.assertEqual((result.returncode, result.stderr), (0, "\ufffd damaged.txt"))


if __name__ == "__main__":
    unittest.main()
