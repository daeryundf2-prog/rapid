"""A run written again into the folder of an earlier run: extract copies, carving and the earlier records."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run import stages as run_stages
from rapidtriage.core.run.pipeline import (
    _earlier_run_records,
    _set_aside_earlier_run_records,
)
from rapidtriage.core.run.profiles import RunModeError
from rapidtriage.core.run.stage_state import RunPaths
from tests.test_rapidtriage_run import build_run_fixture

MANIFEST = "rapidtriage-extract-manifest.json"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class RunRerunOutputTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "case-root"
        self.root.mkdir()
        self.out = self.base / "run-out"

    def run_cli(self, *extra: str) -> int:
        return main(["run", str(self.root), "--mode", "fraud", "--output-dir", str(self.out), *extra])

    def test_a_rebuilt_extract_manifest_lists_fresh_copies_and_the_earlier_ones_move_aside(self) -> None:
        build_run_fixture(self.root)
        self.assertEqual(self.run_cli("--extract"), 0)
        first = {name: read_json(self.out / name / MANIFEST) for name in ("docs-extract", "files-extract")}
        self.assertEqual(self.run_cli("--extract"), 0)
        for name, earlier in first.items():
            with self.subTest(name):
                again = read_json(self.out / name / MANIFEST)
                self.assertGreaterEqual(earlier["summary"]["extracted_count"], 1)
                self.assertEqual(again["summary"]["extracted_count"], earlier["summary"]["extracted_count"])
                self.assertNotIn("destination-exists", [row["reason"] for row in again["skipped"]])
                for entry in again["entries"]:
                    self.assertTrue(Path(entry["extracted_path"]).is_file())
                aside = self.out / f"{name}-previous-1"
                moved = read_json(aside / MANIFEST)
                self.assertEqual((moved["moved_from"], moved["moved_to"]), (str(self.out / name), str(aside)))
                self.assertEqual(moved["output_dir"], str(aside))
                self.assertEqual(
                    [(row["relative_path"], row["sha256"]) for row in moved["entries"]],
                    [(row["relative_path"], row["sha256"]) for row in earlier["entries"]],
                )
                for entry in moved["entries"]:
                    self.assertEqual(Path(entry["extracted_path"]), aside / entry["relative_path"])
                    self.assertEqual(hashlib.sha256(Path(entry["extracted_path"]).read_bytes()).hexdigest(), entry["sha256"])

    def test_an_extract_folder_that_cannot_be_moved_stops_the_run_with_a_reason(self) -> None:
        folder = self.base / "docs-extract"
        folder.mkdir()
        (folder / "copy.txt").write_text("earlier copy", encoding="utf-8")
        with (
            patch.object(Path, "rename", side_effect=PermissionError("in use")),
            self.assertRaisesRegex(RunModeError, "다른 출력 폴더"),
        ):
            run_stages._set_aside_earlier_copies(folder, folder / MANIFEST)
        self.assertTrue((folder / "copy.txt").is_file())

    def test_a_run_without_extraction_keeps_an_earlier_folder_it_cannot_move(self) -> None:
        build_run_fixture(self.root)
        self.assertEqual(self.run_cli("--extract"), 0)
        earlier = {name: (self.out / name / MANIFEST).read_bytes() for name in ("docs-extract", "files-extract")}
        original = Path.rename

        def in_use(path, target):
            if Path(path).name in earlier:
                raise PermissionError("synthetic: folder open in another program")
            return original(path, target)

        with patch.object(Path, "rename", in_use):
            self.assertEqual(self.run_cli(), 0)
        steps = {step["name"]: step for step in read_json(self.out / "rapidtriage-run-summary.json")["steps"]}
        for name, data in earlier.items():
            with self.subTest(name):
                self.assertEqual((self.out / name / MANIFEST).read_bytes(), data)
                self.assertFalse((self.out / f"{name}-previous-1").exists())
                self.assertTrue(any("그대로 두었습니다" in message for message in steps[name]["warning_messages"]))

    def test_a_skipped_extract_task_copies_nothing_while_the_other_one_runs(self) -> None:
        build_run_fixture(self.root)
        self.assertEqual(self.run_cli("--extract", "--skip-task", "files-extract"), 0)
        docs = read_json(self.out / "docs-extract" / MANIFEST)
        files = read_json(self.out / "files-extract" / MANIFEST)
        self.assertGreaterEqual(docs["summary"]["extracted_count"], 1)
        self.assertEqual(files["summary"]["extracted_count"], 0)
        self.assertTrue(files["disabled"])
        self.assertEqual([path.name for path in (self.out / "files-extract").iterdir()], [MANIFEST])

    def test_a_resumed_carve_of_changed_evidence_starts_over_instead_of_failing_the_run(self) -> None:
        sample = self.root / "sample.bin"
        sample.write_bytes(b"%PDF-1.4\nsynthetic\n%%EOF")
        args = ("--mode", "recovery", "--carve")
        self.assertEqual(main(["run", str(self.root), *args, "--output-dir", str(self.out)]), 0)
        sample.write_bytes(b"padding before the document\n%PDF-1.4\nsynthetic changed\n%%EOF")
        self.assertEqual(main(["run", str(self.root), *args, "--output-dir", str(self.out), "--resume"]), 0)
        carve = read_json(self.out / "carving" / "rapidtriage-carve.json")
        self.assertFalse(carve["resume"]["resumed_from_checkpoint"])
        self.assertEqual(carve["status"], "complete")
        self.assertEqual(read_json(self.out / "rapidtriage-run-summary.json")["carving"]["status"], "complete")

    def test_a_failed_rerun_moves_the_earlier_summary_report_and_audit_aside(self) -> None:
        build_run_fixture(self.root)
        run_triage_mode(self.root, mode="hacking", output_dir=self.out)
        names = ("rapidtriage-run-summary.json", "rapidtriage-run-report.md", "rapidtriage-run-audit.json")
        earlier = {name: (self.out / name).read_bytes() for name in names}
        with (
            patch.object(run_stages, "_run_timeline_stage", side_effect=RuntimeError("synthetic timeline failure")),
            self.assertRaisesRegex(RuntimeError, "synthetic timeline failure"),
        ):
            run_triage_mode(self.root, mode="hacking", output_dir=self.out, resume=True)
        self.assertEqual(read_json(self.out / "rapidtriage-run-progress.json")["status"], "failed")
        for name, data in earlier.items():
            with self.subTest(name):
                self.assertFalse((self.out / name).exists())
                stem, suffix = name.rsplit(".", 1)
                self.assertEqual((self.out / f"{stem}-previous-1.{suffix}").read_bytes(), data)

    def test_a_folder_that_cannot_be_listed_does_not_stop_the_failure_record(self) -> None:
        self.out.mkdir()
        summary = self.out / "rapidtriage-run-summary.json"
        summary.write_text("{}", encoding="utf-8")
        records = _earlier_run_records(RunPaths(self.out))
        with patch.object(Path, "exists", side_effect=PermissionError("synthetic: folder not listable")):
            _set_aside_earlier_run_records(records)
        self.assertEqual(summary.read_text(encoding="utf-8"), "{}")


if __name__ == "__main__":
    unittest.main()
