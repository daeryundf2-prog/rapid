from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("run_test_shard", REPO_ROOT / "scripts" / "run-test-shard.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SHARD = _load()


def _module(name: str, calls: list[str]) -> types.ModuleType:
    module = types.ModuleType(name)

    class Case(unittest.TestCase):
        @classmethod
        def setUpClass(cls) -> None:
            calls.append(f"{name}.setUpClass")

        def test_one(self) -> None:
            calls.append(f"{name}.one")

        def test_two(self) -> None:
            calls.append(f"{name}.two")

    Case.__module__ = name
    module.Case = Case
    return module


def _report(shard: int, of: int, modules: list[str], *, ok: bool = True, all_modules=("a", "b", "c")) -> dict:
    return {
        "shard": shard,
        "of": of,
        "modules": modules,
        "all_modules": sorted(all_modules),
        "shard_tests": len(modules),
        "total_tests": len(all_modules),
        "ok": ok,
    }


class SplitTests(unittest.TestCase):
    def test_every_module_lands_in_exactly_one_shard(self) -> None:
        weights = {f"test_{index}": float(index * 37 % 11) for index in range(50)}
        for count in (1, 2, 5, 7):
            shards = SHARD.split(weights, count)
            placed = [key for shard in shards for key in shard]
            self.assertEqual(sorted(placed), sorted(weights))
            self.assertEqual(len(shards), count)

    def test_split_is_deterministic_and_balances_heaviest_first(self) -> None:
        weights = {"a": 10.0, "b": 9.0, "c": 5.0, "d": 4.0, "e": 1.0}
        self.assertEqual(SHARD.split(weights, 2), [["a", "d", "e"], ["b", "c"]])
        self.assertEqual(SHARD.split(dict(reversed(weights.items())), 2), [["a", "d", "e"], ["b", "c"]])

    def test_measured_seconds_replace_file_size_and_scale_unmeasured_modules(self) -> None:
        sizes = {"a": 100, "b": 200}
        original = SHARD.module_bytes
        SHARD.module_bytes = sizes.__getitem__
        try:
            self.assertEqual(SHARD.module_weights(["a", "b"], []), {"a": 100.0, "b": 200.0})
            with tempfile.TemporaryDirectory() as directory:
                weights_file = Path(directory) / "weights.json"
                weights_file.write_text('{"a": 50.0}', encoding="utf-8")
                self.assertEqual(SHARD.module_weights(["a", "b"], [weights_file]), {"a": 50.0, "b": 100.0})
        finally:
            SHARD.module_bytes = original


class ShardSuiteTests(unittest.TestCase):
    def test_kept_modules_run_whole_with_class_fixtures_and_are_timed(self) -> None:
        calls: list[str] = []
        loader = SHARD.ModuleTaggingLoader()
        suite = unittest.TestSuite(loader.loadTestsFromModule(_module(name, calls)) for name in ("test_a", "test_b"))
        groups = SHARD.group_by_module(suite)
        self.assertEqual(list(groups), ["test_a", "test_b"])
        seconds: dict[str, float] = {}
        kept = unittest.TestSuite(SHARD.TimedSuite(key, child, seconds) for key in ["test_b"] for child in groups[key])
        result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(kept)
        self.assertTrue(result.wasSuccessful())
        self.assertEqual(result.testsRun, 2)
        self.assertEqual(calls, ["test_b.setUpClass", "test_b.one", "test_b.two"])
        self.assertEqual(list(seconds), ["test_b"])

    def test_partition_check_refuses_a_missing_or_doubled_module(self) -> None:
        groups = {"a": [], "b": []}
        SHARD.check_partition([["a"], ["b"]], groups)
        with self.assertRaises(SystemExit):
            SHARD.check_partition([["a"], []], groups)
        with self.assertRaises(SystemExit):
            SHARD.check_partition([["a", "b"], ["b"]], groups)


class VerifyReportsTests(unittest.TestCase):
    def test_complete_passing_leg_verifies(self) -> None:
        self.assertEqual(SHARD.verify_reports([_report(1, 2, ["a", "c"]), _report(2, 2, ["b"])]), [])

    def test_missing_shard_missing_module_and_failure_are_reported(self) -> None:
        self.assertEqual(SHARD.verify_reports([]), ["no shard reports"])
        problems = SHARD.verify_reports([_report(1, 3, ["a"]), _report(2, 3, ["b"], ok=False)])
        self.assertTrue(any("expected shards 1..3" in problem for problem in problems), problems)
        self.assertTrue(any("ran in no shard: c" in problem for problem in problems), problems)
        self.assertTrue(any("shard 2 failed" in problem for problem in problems), problems)

    def test_module_in_two_shards_is_reported(self) -> None:
        problems = SHARD.verify_reports([_report(1, 2, ["a", "b"]), _report(2, 2, ["b", "c"])])
        self.assertTrue(any("more than one shard" in problem for problem in problems), problems)

    def test_mark_failed_turns_a_passing_report_into_a_failed_shard(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "shard-2.json"
            self.assertFalse(SHARD.mark_failed(path))
            report = dict(_report(2, 2, ["b"]), module_seconds={"b": 1.5})
            path.write_text(json.dumps(report), encoding="utf-8")
            self.assertTrue(SHARD.mark_failed(path))
            marked = json.loads(path.read_text(encoding="utf-8"))
        self.assertFalse(marked["ok"])
        self.assertEqual(marked["module_seconds"], {"b": 1.5})
        problems = SHARD.verify_reports([_report(1, 2, ["a", "c"]), marked])
        self.assertEqual(problems, ["shard 2 failed or ran no tests"])


if __name__ == "__main__":
    unittest.main()
