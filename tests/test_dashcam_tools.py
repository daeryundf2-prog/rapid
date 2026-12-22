from __future__ import annotations

import csv
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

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
