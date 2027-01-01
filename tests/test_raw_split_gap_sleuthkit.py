"""Sleuth Kit never gets the split parts after a missing one: their offsets in the image are unknown."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.disk_image.extraction import raw_image_source_signature


class SleuthKitSplitGapTests(unittest.TestCase):
    def test_explicit_duplicate_parts_do_not_restore_offsets_after_a_gap(self) -> None:
        from rapidtriage.core.image_parts import raw_image_parts

        for numbers in (("001", "01", "003"), ("001", "01", "002", "003")):
            parts = raw_image_parts([Path(f"disk.{suffix}") for suffix in numbers])
            self.assertTrue(parts.problem)
            self.assertEqual(parts.readable, ())

    def test_a_copy_made_from_parts_of_one_number_is_not_reused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            parts = [Path(tmp_dir) / f"disk.{suffix}" for suffix in ("001", "01", "003")]
            for part in parts:
                part.write_bytes(b"x")
            self.assertTrue(raw_image_source_signature(parts)["parts"][0]["repeated_number"])
            self.assertNotIn("repeated_number", raw_image_source_signature(parts[::2])["parts"][0])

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
        self.assertTrue(any("읽지 않은 조각: disk.004" in warning for warning in result.warnings))


if __name__ == "__main__":
    unittest.main()
