"""Compare committed product trees with one driver, including failed baseline runs."""

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/console-compare.py"
SPEC = importlib.util.spec_from_file_location("console_compare", SCRIPT)
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)


class ConsoleComparisonTest(unittest.TestCase):
    def test_revision_isolation_and_partial_report(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp).resolve()

            def git(*args):
                return subprocess.check_output(
                    ["git", *args], cwd=repo, text=True
                ).strip()

            git("init", "--quiet")
            product = repo / "screen"
            for state in ("before", "after"):
                product.write_text(state, encoding="utf-8")
                git("add", "screen")
                git(
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "-c",
                    "commit.gpgSign=false",
                    "commit",
                    "--quiet",
                    "-m",
                    state,
                )
            product.write_text("staged", encoding="utf-8")
            git("add", "screen")
            product.write_text("work in progress", encoding="utf-8")
            original_index = git("write-tree")
            flow = repo / "flow.json"
            flow.write_text('{"steps": []}', encoding="utf-8")
            output = repo / "report"
            observed = []

            def record_checkpoint(tool_root, revision_root, scenario, side, scratch):
                self.assertFalse(scratch.is_relative_to(output))
                self.assertEqual(tool_root, repo)
                state = (revision_root / "screen").read_text(encoding="utf-8")
                observed.append(state)
                self.assertEqual(scenario.read_bytes(), flow.read_bytes())
                side.mkdir()
                (side / "01-files.png").write_bytes(state.encode())
                ok = state == "after"
                (side / "result.json").write_text(
                    json.dumps(
                        {
                            "ok": ok,
                            "consoleErrors": 0,
                            "networkRequests": 3,
                            "checkpoints": [
                                {"name": "files", "screenshot": "01-files.png"}
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                return 0 if ok else 1

            args = [
                "--base",
                "HEAD~",
                "--head",
                "HEAD",
                "--script",
                str(flow),
                "--output",
                str(output),
                "--artifact-url",
                "https://example.invalid/review",
            ]
            with patch.object(compare, "drive", side_effect=record_checkpoint):
                self.assertEqual(compare.main(args, repo), 1)
                with self.assertRaises(FileExistsError):
                    compare.main(args, repo)
            self.assertEqual(observed, ["before", "after"])
            report = (output / "summary.md").read_text(encoding="utf-8")
            self.assertIn(
                f"| before | `{git('rev-parse', 'HEAD~')[:12]}` | **failed**", report
            )
            self.assertIn(
                f"| after | `{git('rev-parse', 'HEAD')[:12]}` | passed", report
            )
            self.assertIn("https://example.invalid/review/before/01-files.png", report)
            self.assertIn("https://example.invalid/review/after/01-files.png", report)
            self.assertIn("| differ |", report)
            self.assertEqual(list(output.glob(".revision-*")), [])
            self.assertEqual(git("write-tree"), original_index)
            self.assertEqual(product.read_text(encoding="utf-8"), "work in progress")

    def test_startup_failures_still_produce_local_review_summary(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp).resolve()
            flow = repo / "flow.json"
            flow.write_text('{"steps": []}', encoding="utf-8")
            output = repo / "report"
            args = ["--script", str(flow), "--output", str(output)]
            with (
                patch.object(compare, "commit", return_value="a" * 40),
                patch.object(subprocess, "run"),
                patch.object(compare, "drive", return_value=7) as drive,
            ):
                self.assertEqual(compare.main(args, repo), 1)
            self.assertEqual(drive.call_count, 2)
            report = (output / "summary.md").read_text(encoding="utf-8")
            self.assertIn("[scenario](scenario.json)", report)
            self.assertEqual(report.count("Exit 7; missing result.json"), 2)
            self.assertNotIn("![", report)
            self.assertEqual(list(output.glob(".revision-*")), [])
