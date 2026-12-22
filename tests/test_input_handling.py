"""Input handling: lookups, paths, links, databases, archives and property lists of a source stay within set bounds."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dashcam_tools
from rapidtriage.core import e01_lazy
from rapidtriage.core.artifacts import run_artifact_collection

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

    @unittest.skipUnless(sys.version_info >= (3, 11), "worker processes need Python 3.11")
    def test_worker_processes(self) -> None:
        """Python documentation, multiprocessing "Contexts and start methods" and ``-P``."""
        for name in ("multiprocessing", "rapidtriage"):
            (self.folder / name).mkdir()
            (self.folder / name / "__init__.py").write_text("open('imported', 'w').close()\n", encoding="utf-8")
        script = self.folder / "tool" / "pool.py"
        script.parent.mkdir()
        script.write_text(
            "from concurrent.futures import ProcessPoolExecutor\n"
            "from rapidtriage.core.run.artifact_processes import worker_context\n"
            "if __name__ == '__main__':\n"
            "    with ProcessPoolExecutor(1, mp_context=worker_context()) as pool:\n"
            "        print(pool.submit(len, 'abc').result())\n",
            encoding="utf-8",
        )
        result = self.run_python(str(script))
        self.assertEqual(result.stdout.strip(), "3", result.stderr[-500:])
        self.assertFalse((self.folder / "imported").exists())

    def test_tree_server_process(self) -> None:
        with mock.patch("rapidtriage.core.e01_lazy.subprocess.Popen") as started:
            e01_lazy._launch(self.folder / "stage" / ".." / "tree")
        command, options = started.call_args.args[0], started.call_args.kwargs
        self.assertEqual((Path(options["cwd"]), Path(command[-1])), (REPO_ROOT, self.folder / "tree"))

    @unittest.skipUnless(sys.version_info >= (3, 11), "-P")
    def test_dashcam_commands(self) -> None:
        (self.folder / "dashcam_tools").mkdir()
        (self.folder / "dashcam_tools" / "__init__.py").write_text("raise SystemExit('local module')\n", encoding="utf-8")
        result = subprocess.run(
            [*dashcam_tools.module_command("rename"), "--help"], cwd=self.folder, env=dashcam_tools.module_environment(),
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr[-500:])

    @unittest.skipUnless(os.name == "nt", "batch files")
    def test_launcher_files(self) -> None:
        """Microsoft Learn, NeedCurrentDirectoryForExePathW."""
        (self.folder / "scripts").mkdir()
        (self.folder / "where.bat").write_text("@echo local\n", encoding="ascii")
        (self.folder / "powershell.bat").write_text("@echo local\n", encoding="ascii")
        for name in ("start-rapidtriage", "smoke-test-rapidtriage"):
            with self.subTest(name):
                launcher = self.folder / "scripts" / f"{name}.bat"
                shutil.copy(REPO_ROOT / "scripts" / "windows" / launcher.name, launcher)
                launcher.with_suffix(".ps1").write_text("Write-Output started\n", encoding="ascii")
                shell = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe")
                result = subprocess.run([shell, "/d", "/c", str(launcher)], cwd=self.folder, capture_output=True, text=True, timeout=120)
                self.assertEqual(result.stdout.split(), ["started"], result.stderr[-500:])


@unittest.skipUnless(os.name == "nt", "NTFS junctions")
class LinkTests(unittest.TestCase):
    """docs/rapidtriage-known-limitations.md: links that leave the run root are not followed."""

    def test_collectors(self) -> None:
        import _winapi

        history = "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
        with tempfile.TemporaryDirectory() as name:
            outside, root = Path(name) / "outside", Path(name) / "root"
            for home in (outside / "Users/other", root / "Users/kim"):
                (home / history).parent.mkdir(parents=True)
                (home / history).write_text("Get-Date\n", encoding="utf-8")
            _winapi.CreateJunction(str(outside / "Users/other"), str(root / "Users/other"))
            _winapi.CreateJunction(str(root / "Users/kim"), str(root / "Users/alias"))
            records = Path(name) / "rows.jsonl"
            for options in ({}, {"records_path": records}):
                with self.subTest(streamed=bool(options)):
                    payload = run_artifact_collection(root, kind="windows-execution", **options)
                    lines = records.read_text(encoding="utf-8").splitlines() if options else []
                    rows = [json.loads(line) for line in lines] or payload["artifacts"]
                    users = {row["details"]["user"] for row in rows if "history" in row["artifact_type"]}
                    self.assertEqual(users, {"kim", "alias"})


if __name__ == "__main__":
    unittest.main()
