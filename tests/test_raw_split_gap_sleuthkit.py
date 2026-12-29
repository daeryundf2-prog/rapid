"""Sleuth Kit never gets the split parts after a missing one: their offsets in the image are unknown."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.extraction_failures.stage_files import RAW_IMAGE_STAGE_STATUS_NAME


def _sleuth_kit_runner(commands: list[list[str]]):
    def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
        commands.append(list(command))
        if command[1:] == ["--version"]:
            return subprocess.CompletedProcess(command, 0, f"{command[0]} 1.0\n", "")
        if command[0] == "mmls":
            return subprocess.CompletedProcess(command, 0, "001: 0000002048 0000020000 NTFS\n", "")
        if command[0] == "tsk_recover":
            Path(command[-1]).mkdir(parents=True, exist_ok=True)
            (Path(command[-1]) / "report.txt").write_text("recovered", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    return runner


class SleuthKitSplitGapTests(unittest.TestCase):
    def test_explicit_duplicate_parts_do_not_restore_offsets_after_a_gap(self) -> None:
        from rapidtriage.core.image_parts import raw_image_parts

        for numbers in (("001", "01", "003"), ("001", "01", "002", "003")):
            parts = raw_image_parts([Path(f"disk.{suffix}") for suffix in numbers])
            self.assertTrue(parts.problem)
            self.assertEqual(parts.readable, ())

    def test_parts_after_a_missing_part_are_left_out_and_named(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            for name in ("disk.001", "disk.002", "disk.004"):
                (root / name).write_bytes(name.encode())
            commands: list[list[str]] = []

            def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
                commands.append(list(command))
                if command[1:] == ["--version"]:
                    return subprocess.CompletedProcess(command, 0, f"{command[0]} 1.0\n", "")
                if command[0] == "mmls":
                    return subprocess.CompletedProcess(command, 0, "001: 0000002048 0000020000 NTFS\n", "")
                if command[0] == "tsk_recover":
                    Path(command[-1]).mkdir(parents=True, exist_ok=True)
                return subprocess.CompletedProcess(command, 0, "", "")

            result = extract_raw_image_to_directory(
                root / "disk.001", root / "stage", runner=runner, tool_resolver=lambda name: f"/usr/bin/{name}"
            )

        sleuth_kit = [
            command
            for command in commands
            if command[0] in ("mmls", "tsk_recover") and any(Path(argument).name == "disk.001" for argument in command)
        ]
        self.assertEqual({command[0] for command in sleuth_kit}, {"mmls", "tsk_recover"})
        for command in sleuth_kit:
            parts = [Path(argument).name for argument in command if Path(argument).suffix in (".001", ".002", ".004")]
            self.assertEqual(parts, ["disk.001", "disk.002"])
        self.assertTrue(any("disk.004" in warning and "left out" in warning for warning in result.warnings))

    def test_a_recovery_recorded_across_the_gap_is_set_aside_not_resumed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            for name in ("disk.001", "disk.002", "disk.004"):
                (root / name).write_bytes(name.encode())
            commands: list[list[str]] = []
            stage = root / "stage"

            def extract():
                return extract_raw_image_to_directory(
                    root / "disk.001", stage, runner=_sleuth_kit_runner(commands), tool_resolver=lambda name: f"/usr/bin/{name}"
                )

            def recoveries() -> int:
                return sum(1 for command in commands if command[0] == "tsk_recover" and command[1:] != ["--version"])

            extract()
            resumed = extract()
            self.assertEqual(recoveries(), 1)
            self.assertTrue(any("resumed" in warning for warning in resumed.warnings))
            # WHY: the record an earlier version wrote gave Sleuth Kit every part, disk.004 at disk.003's offset.
            checkpoint_path = stage / RAW_IMAGE_STAGE_STATUS_NAME
            checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            argv = checkpoint["tool_inputs"]["tsk_recover_argv"]
            checkpoint["tool_inputs"]["tsk_recover_argv"] = [*argv[:-1], str((root / "disk.004").resolve()), argv[-1]]
            checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")

            again = extract()

            self.assertEqual(recoveries(), 2)
            self.assertTrue((root / "stage-previous-1").is_dir())
            self.assertFalse(any("resumed" in warning for warning in again.warnings))
            self.assertTrue(any("stage-previous-1" in warning for warning in again.warnings))


if __name__ == "__main__":
    unittest.main()
