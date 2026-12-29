#!/usr/bin/env python3
"""Run one shard of ``python -m unittest discover -s tests`` so CI can spread the suite over jobs.

Discovery is the same as ``python -m unittest discover -s tests``: the same loader, start
directory, pattern and import path, every test module imported in every shard. The discovered
modules are then split into ``--of`` shards, heaviest first, each to the lightest shard. A
module weighs its file size, or its measured seconds when ``--weights`` names a JSON file of
``{"module": seconds}`` (the ``module_seconds`` of the reports below, merged). This run keeps the
modules of ``--shard`` in discovery order and runs them as ``unittest`` would.

Every run checks that the shards are disjoint and together hold every discovered test, and
``--report`` writes what this shard ran. ``--verify DIR`` reads the reports of one OS/Python
leg and fails unless shards 1..N all reported, passed, and together ran every module once.
``--mark-failed REPORT`` sets ``ok`` false in a report whose test step then failed anyway (the
report is written before interpreter teardown).

    python scripts/run-test-shard.py --shard 2 --of 5 --report shard-reports/shard-2.json
    python scripts/run-test-shard.py --of 5 --list
    python scripts/run-test-shard.py --verify shard-reports
    python scripts/run-test-shard.py --mark-failed shard-reports/shard-2.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
START_DIR = "tests"


class ModuleTaggingLoader(unittest.TestLoader):
    """A ``TestLoader`` that records which test module each loaded suite came from."""

    def loadTestsFromModule(self, module, *args, **kwargs):
        suite = super().loadTestsFromModule(module, *args, **kwargs)
        suite.shard_module = module.__name__
        return suite


class TimedSuite(unittest.TestSuite):
    """One module's suite; adds its wall time to ``seconds[key]`` when it runs."""

    def __init__(self, key: str, child: unittest.TestSuite, seconds: dict[str, float]) -> None:
        super().__init__([child])
        self.key = key
        self.seconds = seconds

    def run(self, result, debug=False):
        start = time.perf_counter()
        try:
            return super().run(result, debug)
        finally:
            self.seconds[self.key] = self.seconds.get(self.key, 0.0) + time.perf_counter() - start


def iter_tests(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from iter_tests(test)
        else:
            yield test


def module_key(child: unittest.TestSuite) -> str | None:
    """The test module a top-level discovered suite belongs to, or None for an empty suite."""
    key = getattr(child, "shard_module", None)
    if key:
        return key
    for test in iter_tests(child):
        # WHY: unittest's loader reports a module that fails to import, or raises SkipTest, in one
        # format: a single test whose method name is the module name.
        return test._testMethodName
    return None


def group_by_module(suite: unittest.TestSuite) -> dict[str, list[unittest.TestSuite]]:
    groups: dict[str, list[unittest.TestSuite]] = {}
    for child in suite:
        key = module_key(child)
        if key is None:
            if child.countTestCases():
                raise SystemExit(f"run-test-shard: cannot place a discovered suite: {child!r}")
            continue
        groups.setdefault(key, []).append(child)
    return groups


def module_bytes(key: str) -> int:
    path = REPO_ROOT / START_DIR / Path(*key.split("."))
    for candidate in (path.with_suffix(".py"), path / "__init__.py"):
        if candidate.is_file():
            return candidate.stat().st_size
    return 0


def module_weights(keys, weight_files) -> dict[str, float]:
    sizes = {key: float(module_bytes(key)) for key in keys}
    timed: dict[str, float] = {}
    for path in weight_files:
        timed.update(json.loads(Path(path).read_text(encoding="utf-8")))
    known = [key for key in keys if key in timed]
    known_bytes = sum(sizes[key] for key in known)
    if not known or not known_bytes:
        return sizes
    seconds_per_byte = sum(timed[key] for key in known) / known_bytes
    return {key: float(timed[key]) if key in timed else sizes[key] * seconds_per_byte for key in keys}


def split(weights: dict[str, float], count: int) -> list[list[str]]:
    """Heaviest module first, each to the lightest shard (ties: lower name, lower shard)."""
    shards: list[list[str]] = [[] for _ in range(count)]
    loads = [0.0] * count
    for key in sorted(weights, key=lambda name: (-weights[name], name)):
        index = min(range(count), key=lambda shard: (loads[shard], shard))
        shards[index].append(key)
        loads[index] += weights[key]
    return shards


def check_partition(shards: list[list[str]], groups: dict[str, list[unittest.TestSuite]]) -> None:
    placed = [key for shard in shards for key in shard]
    if len(placed) != len(set(placed)) or set(placed) != set(groups):
        raise SystemExit("run-test-shard: the shards do not hold every discovered module exactly once")


class ShardProgram(unittest.TestProgram):
    """``python -m unittest discover`` with the discovered suite cut down to one shard."""

    def __init__(self, *, shard: int, of: int, weight_files, report: str | None, **kwargs) -> None:
        self.shard = shard
        self.of = of
        self.weight_files = weight_files
        self.report = report
        self.seconds: dict[str, float] = {}
        self.summary: dict[str, object] = {}
        super().__init__(**kwargs)

    def createTests(self, *args, **kwargs):
        started = time.perf_counter()
        super().createTests(*args, **kwargs)
        groups = group_by_module(self.test)
        shards = split(module_weights(groups, self.weight_files), self.of)
        check_partition(shards, groups)
        mine = set(shards[self.shard - 1])
        self.test = self.testLoader.suiteClass(
            TimedSuite(key, child, self.seconds)
            for key, children in groups.items()
            if key in mine
            for child in children
        )
        total = sum(child.countTestCases() for children in groups.values() for child in children)
        self.summary = {
            "shard": self.shard,
            "of": self.of,
            "modules": sorted(mine),
            "all_modules": sorted(groups),
            "shard_tests": self.test.countTestCases(),
            "total_tests": total,
            "discovery_seconds": round(time.perf_counter() - started, 1),
        }
        print(
            f"run-test-shard: shard {self.shard}/{self.of}: {len(mine)} of {len(groups)} modules, "
            f"{self.summary['shard_tests']} of {total} tests; the {self.of} shards are disjoint and "
            f"cover every discovered test (discovery {self.summary['discovery_seconds']} s)",
            file=sys.stderr,
            flush=True,
        )

    def runTests(self):
        try:
            super().runTests()
        finally:
            self.write_report()

    def write_report(self) -> None:
        if not self.report or not self.summary:
            return
        result = getattr(self, "result", None)
        report = dict(self.summary)
        report["ok"] = bool(result is not None and result.wasSuccessful() and result.testsRun)
        report["tests_run"] = result.testsRun if result is not None else 0
        report["module_seconds"] = {key: round(value, 2) for key, value in sorted(self.seconds.items())}
        path = Path(self.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        slowest = sorted(self.seconds.items(), key=lambda item: -item[1])[:15]
        print("run-test-shard: slowest modules: " + ", ".join(f"{key} {value:.0f} s" for key, value in slowest), file=sys.stderr)


def verify_reports(reports: list[dict]) -> list[str]:
    """Problems with one leg's shard reports; empty when shards 1..N all ran, passed and cover the suite."""
    if not reports:
        return ["no shard reports"]
    problems = []
    first = reports[0]
    for field in ("of", "all_modules", "total_tests"):
        if any(report[field] != first[field] for report in reports):
            problems.append(f"the shard reports disagree on {field}")
    shards = sorted(report["shard"] for report in reports)
    if shards != list(range(1, first["of"] + 1)):
        problems.append(f"expected shards 1..{first['of']}, got {shards}")
    placed = [key for report in reports for key in report["modules"]]
    if len(placed) != len(set(placed)):
        problems.append("a module ran in more than one shard")
    missing = sorted(set(first["all_modules"]) - set(placed))
    if missing:
        problems.append(f"{len(missing)} modules ran in no shard: {', '.join(missing[:20])}")
    if sum(report["shard_tests"] for report in reports) != first["total_tests"]:
        problems.append(f"the shards ran {sum(report['shard_tests'] for report in reports)} tests, discovery found {first['total_tests']}")
    problems.extend(f"shard {report['shard']} failed or ran no tests" for report in reports if not report["ok"])
    return problems


def mark_failed(path: Path) -> bool:
    """Set ``ok`` false in a shard report (module timings kept); False when there is no report."""
    if not path.is_file():
        return False
    report = json.loads(path.read_text(encoding="utf-8"))
    report["ok"] = False
    path.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return True


def discover() -> unittest.TestSuite:
    return ModuleTaggingLoader().discover(START_DIR)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    parser.add_argument("--shard", type=int, help="1-based shard to run")
    parser.add_argument("--of", type=int, help="number of shards")
    parser.add_argument("--weights", action="append", default=[], help="JSON {module: seconds}; repeatable")
    parser.add_argument("--report", help="write this shard's JSON report here")
    parser.add_argument("--list", action="store_true", help="print the split and run nothing")
    parser.add_argument("--verify", metavar="DIR", help="check the shard-*.json reports of one leg")
    parser.add_argument("--mark-failed", metavar="REPORT", help="set ok false in a shard report whose test step failed")
    args, unittest_args = parser.parse_known_args(argv)

    if args.mark_failed:
        if mark_failed(Path(args.mark_failed)):
            print(f"run-test-shard: marked {args.mark_failed} failed: the test step did not succeed", file=sys.stderr)
        return 0

    if args.verify:
        paths = sorted(Path(args.verify).glob("shard-*.json"))
        problems = verify_reports([json.loads(path.read_text(encoding="utf-8")) for path in paths])
        for problem in problems:
            print(f"run-test-shard: {problem}", file=sys.stderr)
        if not problems:
            print(f"run-test-shard: {len(paths)} shard reports: every module ran once and passed")
        return 1 if problems else 0

    if not args.of or args.of < 1 or (not args.list and not (args.shard and 1 <= args.shard <= args.of)):
        parser.error("give --of N >= 1 and --shard K with 1 <= K <= N (or --list)")
    # WHY: `python -m unittest` puts the checkout root first on sys.path, not scripts/; the shard
    # imports the test modules and fixture artifacts from the same paths as that CLI.
    os.chdir(REPO_ROOT)
    sys.path[0] = str(REPO_ROOT)

    if args.list:
        groups = group_by_module(discover())
        shards = split(module_weights(groups, args.weights), args.of)
        check_partition(shards, groups)
        for index, shard in enumerate(shards, 1):
            tests = sum(child.countTestCases() for key in shard for child in groups[key])
            print(f"shard {index}/{args.of}: {len(shard)} modules, {tests} tests")
        return 0

    ShardProgram(
        shard=args.shard,
        of=args.of,
        weight_files=args.weights,
        report=args.report,
        module=None,
        argv=["run-test-shard", "discover", "-s", START_DIR, *unittest_args],
        testLoader=ModuleTaggingLoader(),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
