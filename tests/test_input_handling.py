"""Input handling: lookups, paths, links, databases, archives and property lists of a source stay within set bounds."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class LookupTests(unittest.TestCase):
    """Programs and modules are found the same way from every working folder."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)

    def run_python(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        environment = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
        return subprocess.run(
            [sys.executable, *arguments], cwd=self.folder, env=environment, capture_output=True, text=True, timeout=120
        )

    def test_module_lookup(self) -> None:
        """Python documentation, ``sys.path``."""
        for name in ("csv", "sqlite3", "yaml"):
            (self.folder / f"{name}.py").write_text("raise SystemExit('local module')\n", encoding="utf-8")
        result = self.run_python("-m", "rapidtriage", "--help")
        self.assertNotIn("local module", result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr[-500:])

    @unittest.skipUnless(hasattr(sys.flags, "safe_path"), "Python 3.11")
    def test_module_lookup_with_a_safe_path(self) -> None:
        """Python documentation, ``-P``: the first entry is then the standard library."""
        code = "import sys; before = list(sys.path); sys.argv[0] = '-m'; import rapidtriage; print(before == sys.path)"
        self.assertEqual(self.run_python("-P", "-c", code).stdout.strip(), "True")

    @unittest.skipUnless(os.name == "nt", "Windows lookup rules")
    def test_program_and_library_lookup(self) -> None:
        """Microsoft Learn: NeedCurrentDirectoryForExePathW, SetDllDirectoryW."""
        system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        shutil.copy(system / "cmd.exe", self.folder / "rtprobe.exe")
        shutil.copy(system / "version.dll", self.folder / "rtprobe.dll")
        (self.folder / "fls.cmd").write_text("@echo local\n", encoding="ascii")
        result = self.run_python(
            "-c",
            "import ctypes, rapidtriage, shutil, subprocess\n"
            "print(shutil.which('rtprobe'), shutil.which('fls', path='relative;.'), bool(shutil.which('cmd')))\n"
            "print(bool(ctypes.windll.kernel32.LoadLibraryW('rtprobe.dll')))\n"
            "try: subprocess.run(['rtprobe', '/c', 'echo local'])\n"
            "except FileNotFoundError: print('not found')\n",
        )
        self.assertEqual(result.stdout.split(), ["None", "None", "True", "False", "not", "found"], result.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
