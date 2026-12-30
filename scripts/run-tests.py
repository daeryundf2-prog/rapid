"""Run every test of a folder: what unittest loads, then with pytest the functions and classes unittest does not know.

The run fails when a test function written in a file belongs to neither or did not run, and lists the reasons for skipping.
It reads functions named ``test_*``; tests that a loop or a call makes are not seen. ``--list`` only compares and runs nothing.
"""

from __future__ import annotations

import argparse
import ast
import inspect
import json
import subprocess
import sys
import tempfile
import traceback
import unittest
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, ClassVar

ROOT = Path(__file__).resolve().parents[1]
Place = tuple[str, int]
"""File and first line of a test function, its decorators included."""


def written_tests(folder: Path) -> dict[Place, str]:
    """Every ``test_*`` function of the modules and classes below ``folder``, with the name to show."""
    found: dict[Place, str] = {}

    def add(body: Iterable[ast.stmt], file: Path, prefix: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                add(node.body, file, f"{prefix}{node.name}.")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("test_"):
                    line = min([node.lineno, *(decorator.lineno for decorator in node.decorator_list)])
                    found[str(file), line] = f"{file.relative_to(folder).as_posix()}: {prefix}{node.name}"
            else:
                add(_statements(node), file, prefix)

    for file in sorted(folder.rglob("*.py")):
        add(ast.parse(file.read_text(encoding="utf-8")).body, file, "")
    return found


def _statements(node: ast.AST) -> list[ast.stmt]:
    """The statements below ``node``, also those of its ``except`` and ``case`` branches."""
    found: list[ast.stmt] = []
    for child in ast.iter_child_nodes(node):
        found.extend([child] if isinstance(child, ast.stmt) else _statements(child))
    return found


def place(function: Callable[..., object]) -> Place | None:
    code = getattr(inspect.unwrap(function), "__code__", None)
    return None if code is None else (str(Path(code.co_filename).resolve()), code.co_firstlineno)


def cases(suite: unittest.TestSuite) -> Iterator[unittest.TestCase]:
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item


class _Result(unittest.TextTestResult):
    """Kept in ``made``, as the runner does not return it when something ends its run."""

    made: ClassVar[_Result]
    last = "none"

    def __init__(self, *args: Any, **options: Any) -> None:
        super().__init__(*args, **options)
        _Result.made = self

    def startTest(self, test: unittest.TestCase) -> None:
        self.last = test.id()
        super().startTest(test)


class _Rest:
    """Pytest plugin: keep the tests at ``wanted`` and note which of them ran and why others were skipped.

    With ``only_list`` the collected ones count, as nothing runs."""

    def __init__(self, wanted: set[Place], *, only_list: bool) -> None:
        self.wanted, self.only_list = wanted, only_list
        self.places: dict[str, Place] = {}
        self.done: set[str] = set()
        self.skipped: list[str] = []

    def pytest_collection_modifyitems(self, items: list) -> None:
        items[:] = [item for item in items if place(item.function) in self.wanted]
        self.places = {item.nodeid: found for item in items if (found := place(item.function)) is not None}

    def pytest_collection_finish(self, session) -> None:
        if self.only_list:
            self.done = {item.nodeid for item in session.items}

    def pytest_runtest_logreport(self, report) -> None:
        # WHY: format: a run that ends early or is filtered collects tests that it never reports on.
        if report.when == "teardown":
            self.done.add(report.nodeid)
        if report.skipped and isinstance(report.longrepr, tuple):
            self.skipped.append(str(report.longrepr[2]).removeprefix("Skipped: "))

    def reached(self) -> set[Place]:
        """The tests that ran with each of their parameters."""
        return set(self.places.values()) - {found for name, found in self.places.items() if name not in self.done}


def run_rest(plan: Path, *, only_list: bool) -> int:
    """The second half, in a process of its own: pytest imports the modules under other names than unittest."""
    import pytest

    wanted = {(file, line) for file, line in json.loads(plan.read_text(encoding="utf-8"))}
    plugin = _Rest(wanted, only_list=only_list)
    options = ["--collect-only", "-qq"] if only_list else ["-q"]
    code = int(pytest.main([*options, "-p", "no:cacheprovider", *sorted({file for file, _line in wanted})], plugins=[plugin]))
    failed = code not in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED)
    plan.write_text(json.dumps({"failed": failed, "reached": sorted(plugin.reached()), "skipped": plugin.skipped}), encoding="utf-8")
    return int(failed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tests-dir", type=Path, default=ROOT / "tests")
    parser.add_argument("--list", action="store_true", help="Compare what is written with what would run, and run nothing.")
    parser.add_argument("--rest", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    # WHY: format: `python -m unittest` puts the working folder first; this folder of scripts must not serve imports instead.
    sys.path[0] = str(Path.cwd())
    if args.rest is not None:
        return run_rest(args.rest, only_list=args.list)
    folder = args.tests_dir.resolve()
    written = written_tests(folder)
    suite = unittest.defaultTestLoader.discover(str(folder))
    loaded = list(cases(suite))
    reached = {found for case in loaded if (method := getattr(type(case), case._testMethodName, None)) and (found := place(method)) is not None}
    broken = [case.id() for case in loaded if type(case).__name__ == "_FailedTest"]
    passed, skipped = not broken, Counter[str]()
    if not args.list:
        try:
            result = unittest.TextTestRunner(warnings=None if sys.warnoptions else "default", resultclass=_Result).run(suite)
            passed = result.wasSuccessful()
        except SystemExit:
            # WHY: format: unittest reports an exit in a test, but one in setUpClass or setUpModule ends its run without a word.
            passed, result = False, _Result.made
            result.printErrors()
            traceback.print_exc()
            print(f"an exit outside a test ended the run after {result.testsRun} of {len(loaded)} tests; the last one was {result.last}")
        skipped.update(reason for _case, reason in result.skipped)

    rest = sorted(written.keys() - reached)
    if rest:
        with tempfile.TemporaryDirectory() as temp:
            plan = Path(temp) / "rest.json"
            plan.write_text(json.dumps(rest), encoding="utf-8")
            code = subprocess.run([sys.executable, __file__, "--rest", str(plan), *(["--list"] if args.list else [])], cwd=folder.parent).returncode
            answer = json.loads(plan.read_text(encoding="utf-8"))
            passed = passed and code == 0 and isinstance(answer, dict) and not answer["failed"]
            # WHY: the plan file keeps its first format when pytest ended early; nothing of it counts as run then.
            ran = {(file, line) for file, line in answer["reached"]} if isinstance(answer, dict) else set()
            skipped.update(answer["skipped"] if isinstance(answer, dict) else [])
    else:
        ran = set()
    lost = [written[where] for where in rest if where not in ran]
    for reason, count in skipped.most_common():
        print(f"skipped {count}: {reason}")
    for name in broken:
        print(f"not importable: {name}")
    for name in lost:
        print(f"never run: {name}")
    print(f"test functions written: {len(written)}; loaded by unittest: {len(written.keys() & reached)}; by pytest: {len(ran)}; by neither: {len(lost)}")
    return 0 if passed and not lost else 1


if __name__ == "__main__":
    raise SystemExit(main())
