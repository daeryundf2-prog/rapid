import json
import runpy
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import fuzz_release
from tests import release_properties


class ReleasePropertyTests(unittest.TestCase):
    def test_known_answers_at_domain_boundaries(self):
        self.assertEqual(
            set(release_properties.TARGETS),
            {"evtx", "ese", "registry", "lnk", "prefetch", "thumbcache", "carving"},
        )
        for name, check in release_properties.TARGETS.items():
            for value in (0, 65535):
                with self.subTest(target=name, value=value):
                    check(value)

    def test_finding_replays_the_same_minimized_assertion(self):
        def probe(value):
            if value < 32:
                raise AssertionError("other property")
            if value & 32:
                raise AssertionError("selected property")

        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            line, _ = fuzz_release.mismatch(probe, 1057)
            fuzz_release.save_case(
                folder, "probe", probe, 1057, line, time.monotonic() + 5
            )
            (test,) = folder.glob("test_*.py")
            (issue,) = folder.glob("*.md")
            self.assertIn("reduced value is 32", issue.read_text(encoding="utf-8"))
            with patch.object(release_properties, "probe", probe, create=True):
                case = runpy.run_path(str(test))["ReleaseRegression"]
                result = unittest.TestResult()
                unittest.defaultTestLoader.loadTestsFromTestCase(case).run(result)
                self.assertEqual(
                    (result.testsRun, len(result.failures), len(result.errors)),
                    (1, 1, 0),
                )
                self.assertIn("selected property", result.failures[0][1])
            with patch.object(
                release_properties, "probe", return_value=None, create=True
            ) as fixed:
                case = runpy.run_path(str(test))["ReleaseRegression"]
                result = unittest.TestResult()
                unittest.defaultTestLoader.loadTestsFromTestCase(case).run(result)
                self.assertTrue(result.wasSuccessful())
                fixed.assert_called_once_with(32)

    def test_missing_console_suite_and_missing_dependencies_are_distinct(self):
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(fuzz_release, "ROOT", Path(temp)),
        ):
            root = Path(temp)
            self.assertEqual(
                fuzz_release.check_console(root, time.monotonic() + 5), ([], 0)
            )
            path = root / "frontend" / fuzz_release.GARDEN[0]
            path.parent.mkdir(parents=True)
            path.write_text("", encoding="utf-8")
            with self.assertRaisesRegex(
                RuntimeError, "Install frontend dev dependencies"
            ):
                fuzz_release.check_console(root, time.monotonic() + 5)

    def test_console_regression_pins_shrunk_trace(self):
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(fuzz_release, "ROOT", Path(temp)),
        ):
            root = Path(temp)
            name = fuzz_release.GARDEN[0]
            source = root / "frontend" / name
            source.parent.mkdir(parents=True)
            source.write_text("const options = { seed: 12, numRuns: 10 };", encoding="utf-8")
            runner = root / "frontend/node_modules/vitest/vitest.mjs"
            runner.parent.mkdir(parents=True)
            runner.touch()

            def failed_property(cmd, **kwargs):
                data = {
                    "numTotalTests": 1,
                    "numPassedTests": 0,
                    "numFailedTests": 1,
                    "testResults": [
                        {
                            "assertionResults": [
                                {
                                    "failureMessages": [
                                        '{ seed: 12, path: "4:0", endOnFailure: true }'
                                    ]
                                }
                            ]
                        },
                    ],
                }
                Path(cmd[-1]).write_text(json.dumps(data), encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 1)

            with patch.object(
                fuzz_release.subprocess, "run", side_effect=failed_property
            ):
                self.assertEqual(
                    fuzz_release.check_console(root, time.monotonic() + 5), ([name], 1)
                )
            (case,) = root.glob("*.regression.test.ts")
            self.assertIn('seed: 12, path: "4:0"', case.read_text(encoding="utf-8"))
            self.assertIn(case.name, (root / (case.name + ".md")).read_text(encoding="utf-8"))
            self.assertEqual(
                source.read_text(encoding="utf-8"), "const options = { seed: 12, numRuns: 10 };"
            )
