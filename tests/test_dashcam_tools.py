from __future__ import annotations

import csv
import datetime as dt
import importlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from dashcam_tools import _rename_impl as rename_impl
from dashcam_tools import ingest, report


class DashcamToolsTests(unittest.TestCase):
    def test_ingest_rsync_copy_wraps_missing_rsync_as_runtime_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            src = root / "src"
            dst = root / "dst"
            src.mkdir()

            with patch("dashcam_tools.ingest.subprocess.run", side_effect=FileNotFoundError("rsync missing")):
                with self.assertRaisesRegex(RuntimeError, "FileNotFoundError: rsync missing"):
                    ingest.rsync_copy(src, dst)

    def test_ingest_unmount_command_converts_missing_tool_to_completed_process(self) -> None:
        with patch("dashcam_tools.ingest.subprocess.run", side_effect=FileNotFoundError("fusermount missing")):
            result = ingest.run_unmount_command(["fusermount", "-u", "/mnt/evidence"])

        self.assertEqual(result.returncode, 127)
        self.assertIn("FileNotFoundError: fusermount missing", result.stderr)

    def test_ingest_run_renamer_counts_failed_profiles(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], check: bool = False, **_options: object):
            calls.append(cmd)
            return SimpleNamespace(returncode=1 if cmd[-1] == "bad" else 0)

        with tempfile.TemporaryDirectory() as tmp_dir:
            with patch("dashcam_tools.ingest.subprocess.run", side_effect=fake_run):
                failures = ingest.run_renamer(
                    Path(tmp_dir),
                    ["good", "bad"],
                    strict_ocr=False,
                    prefer_start=False,
                    workers=1,
                    max_ocr=0,
                    extra_args=[],
                )

        self.assertEqual(failures, 1)
        self.assertEqual([call[-1] for call in calls], ["good", "bad"])

    def ingest(self, root: Path, *sources: Path) -> tuple[int, dict[str, bytes]]:
        """Ingest ``sources``; the exit code and the video files below the destination."""

        def copy(src: Path, dst: Path) -> None:
            """What ``rsync -a --ignore-existing`` does."""
            for path in src.rglob("*"):
                target = dst / path.relative_to(src)
                if path.is_file() and not target.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, target)

        argv = [part for source in sources for part in ("--src", str(source))]
        with patch.object(ingest, "rsync_copy", copy), patch.object(ingest, "run_renamer", return_value=0):
            code = ingest.cli([*argv, "--dest", str(root / "out")])
        files = {path.relative_to(root / "out").as_posix(): path.read_bytes() for path in (root / "out").rglob("*.mp4")}
        return code, files

    def test_ingest_keeps_the_videos_of_two_cards_with_the_same_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            cards = [root / name / "DCIM" for name in ("front", "rear")]
            for card, content in zip(cards, (b"front", b"rear")):
                card.mkdir(parents=True)
                (card / "0001.mp4").write_bytes(content)
            code, files = self.ingest(root, *cards)
            self.assertEqual((code, sorted(files.values())), (0, [b"front", b"rear"]))
            self.assertEqual(self.ingest(root, *cards)[1], files, "the same cards again add nothing")
            (cards[0] / "0001.mp4").write_bytes(b"third")
            self.assertEqual(sorted(self.ingest(root, cards[0])[1].values()), [b"front", b"rear", b"third"])

    def test_ingest_of_an_e01_recovers_deleted_files_and_reports_failed_copies(self) -> None:
        commands: list[list[str]] = []

        def tool(cmd: list[str], **_options: object):
            commands.append(cmd)
            if cmd[0] == "ewfmount":
                (Path(cmd[-1]) / "ewf1").write_bytes(b"raw")
            if cmd[0] == "tsk_recover":
                (Path(cmd[-1]) / "a.mp4").write_bytes(b"video")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            images = [root / name / "card.E01" for name in ("front", "rear")]
            for image in images:
                image.parent.mkdir()
                image.write_bytes(b"EVF")
            with (
                patch.object(ingest, "have", return_value=True),
                patch.object(ingest, "mmls_first_filesystem", return_value=2048),
                patch("dashcam_tools.ingest.subprocess.run", side_effect=tool),
            ):
                code, files = self.ingest(root, *images)
                self.assertEqual((code, len([name for name in files if "_stage" not in name])), (0, 2))
                with patch("dashcam_tools.ingest.shutil.copy2", side_effect=OSError("disk full")):
                    self.assertEqual(self.ingest(root, images[0])[0], 1)
        recover = next(command for command in commands if command[0] == "tsk_recover")
        self.assertIn("-e", recover)
        self.assertNotIn("-a", recover)

    def test_the_window_starts_a_command_the_ingester_accepts(self) -> None:
        toolkit = {name: MagicMock() for name in ("tkinter", "tkinter.filedialog", "tkinter.messagebox")}
        with patch.dict(sys.modules, toolkit):
            gui = importlib.import_module("dashcam_tools.gui")
        self.addCleanup(sys.modules.pop, "dashcam_tools.gui", None)
        with tempfile.TemporaryDirectory() as tmp_dir:
            command = gui.ingest_command(str(Path(tmp_dir) / "missing"), str(Path(tmp_dir) / "out"), ["blackvue"], True, True)
            with patch.object(ingest, "run_renamer", return_value=0) as renamer:
                self.assertEqual(ingest.cli(command[command.index("--src"):]), 1)
        self.assertEqual(renamer.call_args.args[1:4], (["blackvue"], True, True))

    def test_rename_main_returns_nonzero_when_file_rename_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            video = root / "20240102_030405.mp4"
            video.write_bytes(b"video")
            bad_destination = root / "missing-parent" / "20240102_030405.mp4"

            with patch("dashcam_tools._rename_impl.unique_path", return_value=bad_destination):
                exit_code = rename_impl.main(
                    [
                        "--dir",
                        str(root),
                        "--profile",
                        "generic",
                        "--no-meta",
                        "--no-ocr",
                        "--state",
                        str(root / "state.sqlite"),
                    ]
                )

        self.assertEqual(exit_code, 1)

    def test_rename_main_roi_applies_to_its_own_call_only(self) -> None:
        extra_roi = (0.1, 0.2, 0.3, 0.4)
        seen: list[list[tuple[float, float, float, float]]] = []

        def fake_guess(_path: Path, profile: rename_impl.OCRSettings, **_kwargs: object):
            seen.append(list(profile.rois))
            return dt.datetime(2024, 1, 2, 3, 4, 5), "filename"

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "20240102_030405.mp4").write_bytes(b"video")
            argv = ["--dir", str(root), "--profile", "finevu", "--no-ocr", "--dry-run"]
            with patch("dashcam_tools._rename_impl.best_guess_time", side_effect=fake_guess):
                self.assertEqual(rename_impl.main([*argv, "--roi", "0.1,0.2,0.3,0.4"]), 0)
                self.assertEqual(rename_impl.main(argv), 0)

        vendor_roi = (0.0, 0.82, 1.0, 0.18)
        self.assertEqual(seen, [[vendor_roi, extra_roi], [vendor_roi]])

    def test_report_no_ocr_excludes_overlay_times_from_csv_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            video = root / "clip.mp4"
            video.write_bytes(b"video")
            output_csv = root / "timeline.csv"
            output_json = root / "timeline.json"
            with (
                patch.object(rename_impl, "ffprobe_creation_time", return_value=None),
                patch.object(rename_impl, "get_duration_ffprobe", return_value=0),
                patch.object(rename_impl, "detect_overlay_start_time", return_value=dt.datetime(2024, 1, 2)) as ocr,
                patch.object(report, "tool_version", return_value=""),
            ):
                result = report.main([
                    "--dir", str(video), "--no-ocr",
                    "--csv", str(output_csv), "--json", str(output_json),
                ])
            self.assertEqual(result, 0)
            with output_csv.open(encoding="utf-8", newline="") as handle:
                csv_rows = list(csv.DictReader(handle))
            timeline = json.loads(output_json.read_text(encoding="utf-8"))["timeline"]
            for rows in (csv_rows, timeline):
                self.assertIn("file_mtime", [row["event"] for row in rows])
                self.assertNotIn("ocr", [row["source"] for row in rows])
            ocr.assert_not_called()

    def test_report_records_hash_errors_without_silent_degradation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            video = root / "20240102_030405.mp4"
            output_json = root / "timeline.json"
            output_csv = root / "timeline.csv"
            video.write_bytes(b"video")

            with patch("dashcam_tools.report.compute_hash", side_effect=OSError("hash denied")):
                with patch(
                    "dashcam_tools.report.get_file_times",
                    return_value=(None, dt.datetime(2024, 1, 2, 3, 4, 5)),
                ):
                    exit_code = report.main(
                        [
                            "--dir",
                            str(root),
                            "--profile",
                            "generic",
                            "--no-ocr",
                            "--hash",
                            "sha256",
                            "--csv",
                            str(output_csv),
                            "--json",
                            str(output_json),
                        ]
                    )

            payload = json.loads(output_json.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["summary"]["error_count"], 1)
        self.assertTrue(payload["summary"]["degraded"])
        self.assertEqual(payload["errors"][0]["stage"], "hash")
        self.assertIn("OSError: hash denied", payload["errors"][0]["error"])


if __name__ == "__main__":
    unittest.main()
