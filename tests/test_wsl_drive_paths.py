"""Run-start and doctor advisories for Windows drives accessed through WSL."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import wsl
from rapidtriage.core.doctor import format_doctor_text
from rapidtriage.core.run import run_triage_mode


class WslDriveTests(unittest.TestCase):
    def test_wsl_detection(self):
        with (
            patch.object(wsl.sys, "platform", "linux"),
            patch.dict(os.environ, clear=True),
        ):
            with patch.object(
                Path, "read_text", return_value="Linux version 5.15-Microsoft-standard"
            ):
                self.assertTrue(wsl._is_wsl())
            with patch.object(Path, "read_text", return_value="Linux version 6.8"):
                self.assertFalse(wsl._is_wsl())
            with patch.object(Path, "read_text", side_effect=FileNotFoundError):
                self.assertFalse(wsl._is_wsl())
                for key in ("WSL_DISTRO_NAME", "WSL_INTEROP"):
                    with (
                        self.subTest(key=key),
                        patch.dict(os.environ, {key: "fixture"}),
                    ):
                        self.assertTrue(wsl._is_wsl())
                with (
                    patch.object(wsl.sys, "platform", "win32"),
                    patch.dict(os.environ, {"WSL_DISTRO_NAME": "fixture"}),
                ):
                    self.assertFalse(wsl._is_wsl())

    def test_only_wsl_and_a_single_lowercase_drive_letter_warn(self):
        with patch.object(wsl, "_is_wsl", return_value=False):
            self.assertIsNone(wsl.warn_wsl_drive_paths(Path("/mnt/c/evidence"), None))
        with (
            patch.object(wsl, "_is_wsl", return_value=True),
            patch.object(Path, "resolve", lambda path: path),
        ):
            for path in ("/mnt/case", "/mnt/9", "/mnt/CD", "/mnt/C", "/data/mnt/c"):
                with self.subTest(path=path):
                    self.assertIsNone(wsl.warn_wsl_drive_paths(Path(path), None))
            with self.assertLogs(wsl.LOGGER, level="WARNING"):
                command = wsl.warn_wsl_drive_paths(Path("/mnt/c"), None)
            self.assertEqual(
                command, "python -m rapidtriage doctor --input-path 'C:\\'"
            )

    def test_output_only_wsl_warning_in_doctor_json_and_text(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(wsl, "_is_wsl", return_value=True),
        ):
            stdout = io.StringIO()
            # Model the POSIX resolution of the planned paths on Windows test hosts too.
            with (
                patch.object(Path, "resolve", lambda path: path),
                contextlib.redirect_stdout(stdout),
                self.assertLogs(wsl.LOGGER),
            ):
                code = main(
                    [
                        "doctor",
                        "--input-path",
                        "/evidence",
                        "--output-dir",
                        "/mnt/d/results",
                        "--app-data-dir",
                        directory,
                        "--no-write-probe",
                        "--json",
                    ]
                )
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        check = next(
            item for item in payload["checks"] if item["name"] == "wsl-drive-io"
        )
        self.assertEqual(check["status"], "warn")
        command = check["details"]["windows_command"]
        self.assertEqual(
            command,
            r"python -m rapidtriage doctor --input-path $InputPath --output-dir 'D:\results'",
        )
        self.assertIn(command, format_doctor_text(payload))

    def test_run_start_logs_command_and_continues(self):
        # No actual WSL drive is required. Keep all run I/O in a temporary directory
        # and translate the two test directories only for the mount-path probe.
        with tempfile.TemporaryDirectory() as directory:
            root, output = Path(directory) / "evidence", Path(directory) / "out"
            root.mkdir()
            names = {root.resolve(): r"C:\case's files", output.resolve(): r"D:\out"}
            with (
                patch.object(wsl, "_is_wsl", return_value=True),
                patch.object(wsl, "_drive_path", side_effect=names.get),
            ):
                with self.assertLogs(wsl.LOGGER, level="WARNING") as log:
                    summary = run_triage_mode(
                        root, mode="fraud", output_dir=output, read_only=True
                    )
            self.assertIn(
                "python -m rapidtriage run 'C:\\case''s files' --mode fraud --read-only --output-dir 'D:\\out'",
                log.output[0],
            )
            self.assertTrue(Path(summary["outputs"]["files"]).is_file())
