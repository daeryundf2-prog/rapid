"""A run written again into the folder of an earlier run: the copies of the earlier extraction."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run import stages as run_stages
from rapidtriage.core.run.output_claim import used_output_problem
from rapidtriage.core.run.profiles import RunModeError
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

    def test_a_copy_named_like_the_manifest_survives_extraction_and_resume(self) -> None:
        for name in (MANIFEST, "copy-1.json"):
            (self.root / name).write_text(json.dumps({"payment": name}), encoding="utf-8")
        for options in ((), ("--resume",)):
            self.assertEqual(self.run_cli("--extract", *options), 0)
            for stage in ("docs-extract", "files-extract"):
                manifest = self.out / stage / MANIFEST
                payload = read_json(manifest)
                self.assertEqual(len(payload["entries"]), 2)
                for row in payload["entries"]:
                    target = manifest.parent / row["relative_path"]
                    self.assertEqual(target, Path(row["extracted_path"]))
                    self.assertEqual(target.read_bytes(), Path(row["original_path"]).read_bytes())
                    self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), row["sha256"])
                    if not options and Path(row["original_path"]).name == MANIFEST:
                        # Reproduce the old manifest on disk before resuming.
                        target.unlink()
                        row.update(relative_path=MANIFEST, extracted_path=str(manifest))
                if not options:
                    manifest.write_text(json.dumps(payload), encoding="utf-8")

    def test_the_results_of_an_earlier_run_are_not_replaced_unasked(self) -> None:
        build_run_fixture(self.root)
        self.assertEqual(self.run_cli(), 0)
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                if interrupted:
                    (self.out / "rapidtriage-run-summary.json").unlink()
                before = {path: path.read_bytes() for path in self.out.rglob("*") if path.is_file()}
                error = io.StringIO()
                with contextlib.redirect_stderr(error), self.assertRaises(SystemExit) as stopped:
                    self.run_cli()
                self.assertEqual(stopped.exception.code, 2)
                for part in (str(used_output_problem(self.out)), "--resume", "--output-dir", "--overwrite"):
                    self.assertIn(part, error.getvalue())
                self.assertEqual({path: path.read_bytes() for path in self.out.rglob("*") if path.is_file()}, before)
                self.assertEqual(self.run_cli("--resume"), 0)
        self.assertEqual(self.run_cli("--overwrite"), 0)

    def test_a_rebuilt_extract_manifest_lists_fresh_copies_and_the_earlier_ones_move_aside(self) -> None:
        build_run_fixture(self.root)
        self.assertEqual(self.run_cli("--extract"), 0)
        first = {name: read_json(self.out / name / MANIFEST) for name in ("docs-extract", "files-extract")}
        self.assertEqual(self.run_cli("--extract", "--overwrite"), 0)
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

    def test_moving_copies_preserves_a_file_named_like_the_temporary_manifest(self) -> None:
        folder = self.out / "docs-extract"
        folder.mkdir(parents=True)
        name = f".{MANIFEST}.moved"
        (folder / name).write_bytes(b"earlier copy")
        (folder / MANIFEST).write_text(json.dumps({"entries": [{"relative_path": name}]}), encoding="utf-8")
        run_stages._set_aside_earlier_copies(folder, folder / MANIFEST)
        aside = self.out / "docs-extract-previous-1"
        [row] = read_json(aside / MANIFEST)["entries"]
        self.assertEqual(Path(row["extracted_path"]), aside / name)
        self.assertEqual((aside / name).read_bytes(), b"earlier copy")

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
            self.assertEqual(self.run_cli("--overwrite"), 0)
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

    def test_copies_that_cannot_be_moved_keep_their_manifest(self) -> None:
        build_run_fixture(self.root)
        self.assertEqual(self.run_cli("--extract"), 0)
        folder, write = self.out / "docs-extract", run_stages.write_result
        before = (folder / MANIFEST).read_bytes()

        def disk_full(payload: dict, output: Path, **options: object) -> None:
            if output.name.endswith(".moved"):
                raise OSError(28, "synthetic: no space left on device")
            write(payload, output, **options)

        with patch.object(run_stages, "write_result", disk_full), self.assertRaisesRegex(RunModeError, "옮기지 못해"):
            run_stages._set_aside_earlier_copies(folder, folder / MANIFEST)
        self.assertEqual((folder / MANIFEST).read_bytes(), before)
        self.assertEqual(list(self.out.glob("docs-extract-previous-*")), [])

    def test_the_copies_of_a_step_keep_their_digests_when_the_next_step_fails(self) -> None:
        build_run_fixture(self.root)
        self.assertEqual(self.run_cli("--extract"), 0)
        move = run_stages._set_aside_earlier_copies

        def files_in_use(directory: Path, manifest: Path) -> None:
            if directory.name == "files-extract":
                raise RunModeError("synthetic: folder in use")
            move(directory, manifest)

        with patch.object(run_stages, "_set_aside_earlier_copies", files_in_use), self.assertRaises(RunModeError):
            run_triage_mode(self.root, mode="fraud", output_dir=self.out, extract_enabled=True)
        docs = read_json(self.out / "docs-extract" / MANIFEST)
        self.assertGreaterEqual(docs["summary"]["extracted_count"], 1)
        self.assertTrue(all(Path(entry["extracted_path"]).is_file() for entry in docs["entries"]))


if __name__ == "__main__":
    unittest.main()
