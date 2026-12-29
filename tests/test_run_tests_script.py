"""``scripts/run-tests.py`` runs tests of both kinds and fails for one that neither runner knows."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run-tests.py"
UNITTEST = """import unittest
from unittest import mock
class Shared:
    def test_shared(self): pass
class A(Shared, unittest.TestCase):
    @mock.patch("os.sep", "/")
    def test_patched(self): pass
    @unittest.skip("needs a drive")
    def test_skipped(self): pass
"""
PYTEST = """import unittest
import pytest
class B(unittest.TestCase):
    def test_b(self): pass
@pytest.mark.parametrize("value", [1, 2])
def test_value(value): assert value
def test_skip(): pytest.skip("needs a licence")
"""


class RunTestsScriptTests(unittest.TestCase):
    def run_script(self, *options: str, **files: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp).resolve() / "suite"
            folder.mkdir()
            for name, text in files.items():
                (folder / f"{name}.py").write_text(text, encoding="utf-8")
            done = subprocess.run(
                [sys.executable, str(SCRIPT), "--tests-dir", str(folder), *options], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", timeout=120
            )
        return done.returncode, done.stdout

    def test_both_kinds_run_and_the_skipped_are_named(self) -> None:
        code, out = self.run_script(test_unit=UNITTEST, test_plain=PYTEST)
        self.assertIn("test functions written: 6; loaded by unittest: 4; by pytest: 2; by neither: 0", out)
        self.assertIn("skipped 1: needs a drive", out)
        self.assertIn("skipped 1: needs a licence", out)
        self.assertEqual(code, 0, out)

        worker = """import os, tempfile, unittest
from pathlib import Path
class Local(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.calls = 0
    def test_first(self):
        type(self).calls += 1
        root = Path(tempfile.gettempdir())
        self.assertEqual(root.name, str(os.getpid()))
        self.assertEqual(Path(os.environ["RAPIDTRIAGE_STATE_PATH"]).parent, root)
    def test_second(self):
        self.assertEqual(self.calls, 1)
"""
        code, out = self.run_script("--jobs", "2", test_unit=UNITTEST + worker)
        self.assertEqual(code, 0, out)
        self.assertIn("Ran 5 tests", out)
        self.assertIn("skipped 1: needs a drive", out)
        self.assertEqual(self.run_script("--jobs", "0", test_unit=UNITTEST)[0], 2)

    def test_a_test_that_no_runner_knows_fails_the_run(self) -> None:
        for options in ((), ("--list",)):
            code, out = self.run_script(*options, test_plain=PYTEST, helpers="class Lost:\n    def test_lost(self): pass\n")
            self.assertIn("never run: helpers.py: Lost.test_lost", out)
            self.assertEqual(code, 1)

    def test_what_unittest_itself_shows_is_not_lost(self) -> None:
        warned = """import unittest, warnings
class W(unittest.TestCase):
    def test_quiet(self):
        with warnings.catch_warnings(record=True) as seen:
            warnings.warn_explicit("old", DeprecationWarning, "product.py", 1)
        self.assertEqual(seen, [])
"""
        for name, text, said in (("warning", warned, "FAIL: test_quiet"), ("script", "import check_comments\n", "check_comments"), ("gone", "import no_such_module\n", "no_such_module")):
            with self.subTest(name):
                code, out = self.run_script(test_unit=UNITTEST, test_other=text)
                self.assertEqual(code, 1, out)
                self.assertIn(said, out)
                self.assertIn("loaded by unittest: ", out)

    def test_a_pytest_run_that_ends_early_or_is_filtered_is_no_pass(self) -> None:
        for name, text in {
            "ended": "import pytest\ndef test_a(): pytest.exit('x', returncode=0)\ndef test_b(): assert 0\n",
            "a parameter less": "import pytest\n@pytest.mark.parametrize('n', [1, 2])\ndef test_a(n):\n    if n == 2: pytest.exit('x', returncode=0)\n",
            "exit code": "import atexit, os\ndef test_a():\n    atexit.register(os._exit, 0)\n    assert 0\n",
            "below except": "try:\n    import no_such_module\nexcept ImportError:\n    def test_a(): assert 0\n",
            "below for": "for n in (1,):\n    def test_a(): assert 0\n",
        }.items():
            with self.subTest(name):
                code, out = self.run_script(test_plain=text)
                self.assertEqual(code, 1, out)

    def test_a_failure_of_either_kind_fails_the_run(self) -> None:
        code, out = self.run_script("--jobs", "2", test_unit=UNITTEST.replace("def test_shared(self): pass", "def test_shared(self): assert 0"))
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL: test_shared", out)
        self.assertIn("skipped 1: needs a drive", out)
        for name, text in (("test_unit", UNITTEST.replace("def test_shared(self): pass", "def test_shared(self): assert 0")),
                           ("test_plain", PYTEST.replace("assert value", "assert value == 1")), ("test_gone", "import no_such_module\n")):
            with self.subTest(name):
                self.assertEqual(self.run_script(**{"test_unit": UNITTEST, name: text})[0], 1)


if __name__ == "__main__":
    unittest.main()
