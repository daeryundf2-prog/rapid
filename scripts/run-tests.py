"""Run every test of a folder: what unittest loads, then with pytest the functions and classes unittest does not know.

The run fails when a test function written in a file belongs to neither or did not run, and lists the reasons for skipping.
It reads functions named ``test_*``; tests that a loop or a call makes are not seen. ``--list`` only compares and runs nothing.
"""

from __future__ import annotations

import argparse
import ast
import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
import warnings
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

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


def module_suites(loaded: Iterable[unittest.TestCase]) -> dict[str, list[unittest.TestCase]]:
    groups: dict[str, list[unittest.TestCase]] = {}
    for case in loaded:
        groups.setdefault(type(case).__module__, []).append(case)
    return groups


_worker_suites: dict[str, list[unittest.TestCase]] = {}


def start_worker(folder: Path, scratch: Path) -> None:
    root = scratch / str(os.getpid())
    root.mkdir()
    tempfile.tempdir = str(root)
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(root)
    # WHY: discovery imports the sandbox before spawning, so children would inherit one run list and crash artifact folder.
    os.environ.update(
        RAPIDTRIAGE_STATE_PATH=str(root / "runs.json"),
        RAPIDTRIAGE_CRASH_LOG_DIR=str(root / "crash"),
        RAPIDTRIAGE_LOG_DIR=str(root / "logs"),
        RAPIDTRIAGE_TELEMETRY_DIR=str(root / "telemetry"),
    )
    suite = unittest.defaultTestLoader.discover(str(folder))
    _worker_suites.update(module_suites(cases(suite)))


class CombinedResult(unittest.TextTestResult):
    def getDescription(self, test):
        return test if isinstance(test, str) else super().getDescription(test)


def run_module(name: str, ids: list[str]) -> dict:
    group = _worker_suites.pop(name)
    if [case.id() for case in group] != ids:
        raise RuntimeError(f"unittest discovery differs in worker for {name}")
    result = unittest.TextTestResult(sys.stderr, True, 1)
    with warnings.catch_warnings():
        if not sys.warnoptions:
            warnings.simplefilter("default")
        unittest.TestSuite(group).run(result)
    return {
        "testsRun": result.testsRun,
        "unexpectedSuccesses": [result.getDescription(test) for test in result.unexpectedSuccesses],
        **{
            key: [(result.getDescription(test), detail) for test, detail in getattr(result, key)]
            for key in ("errors", "failures", "skipped", "expectedFailures")
        },
    }


def run_parallel(folder: Path, loaded: list[unittest.TestCase], jobs: int) -> unittest.TestResult:
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor
    from concurrent.futures.process import BrokenProcessPool

    groups = module_suites(loaded)

    def dispatch(result: unittest.TestResult) -> None:
        if not groups:
            return
        with tempfile.TemporaryDirectory() as scratch, ProcessPoolExecutor(
            max_workers=min(jobs, len(groups)), mp_context=multiprocessing.get_context("spawn"),
            initializer=start_worker, initargs=(folder, Path(scratch).resolve()),
        ) as pool:
            futures = {
                name: pool.submit(run_module, name, [case.id() for case in group])
                for name, group in sorted(groups.items(), key=lambda pair: -len(pair[1]))
            }
            for name in groups:
                future = futures[name]
                if error := future.exception():
                    result.errors.append((name, f"unittest worker failed: {error}"))
                    continue
                report = future.result()
                result.testsRun += report.pop("testsRun")
                for key, entries in report.items():
                    getattr(result, key).extend(entries)

    try:
        return unittest.TextTestRunner(resultclass=CombinedResult).run(dispatch)
    except (BrokenProcessPool, OSError) as exc:
        print(f"unittest worker failed: {exc}", file=sys.stderr)
        result = unittest.TestResult()
        result.errors.append(("worker", str(exc)))
        return result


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
    parser.add_argument("--jobs", type=int, default=1, help="Run unittest modules in this many processes (default: 1).")
    parser.add_argument("--tests-dir", type=Path, default=ROOT / "tests")
    parser.add_argument("--list", action="store_true", help="Compare what is written with what would run, and run nothing.")
    parser.add_argument("--rest", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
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
        if args.jobs == 1:
            result = unittest.TextTestRunner(warnings=None if sys.warnoptions else "default").run(suite)
        else:
            result = run_parallel(folder, loaded, args.jobs)
        passed = result.wasSuccessful()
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
