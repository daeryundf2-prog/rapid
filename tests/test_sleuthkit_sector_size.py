"""Offsets given to The Sleuth Kit on a disk with 4096-byte sectors.

``mmls`` finds the sector size of a GPT itself; every other tool multiplies ``-o`` by the sector size of the
image, which is 512 for a raw image unless ``-b`` says otherwise (tsk/vs/gpt.c, tools/*/ -b dev_sector_size).
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import e01_native
from rapidtriage.core.disk_image import (
    DiskImageExtractionError,
    build_raw_split_report_grade_validation_plan,
    extract_raw_image_to_directory,
)
from rapidtriage.core.e01 import extract_e01_to_directory
from rapidtriage.core.failures import (
    ENCRYPTED_VOLUME,
    INCOMPLETE_IMAGE,
    explain_failure,
)
from rapidtriage.core.ntfs_metadata import extract_ntfs_metadata
from rapidtriage.core.ntfs_unalloc import open_unallocated_image
from rapidtriage.core.virtual_disk import (
    build_virtual_disk_report_grade_validation_plan,
)
from tests.ewf_writer import ewf_segments
from tests.fat_volume_gen import FatBuilder
from tests.ntfs_volume_gen import VolumeBuilder

MMLS = """GUID Partition Table (EFI)
Offset Sector: 0
Units are in {size}-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Safety Table
004:  000       0000000256   0000025855   0000025600   Basic data partition
"""


class SectorSizeTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.commands: list[list[str]] = []

    def run_tool(self, command):
        command = [str(part) for part in command]
        self.commands.append(command)
        output = ""
        if command[0] == "mmls" and command[1:] != ["--version"]:
            output = MMLS.format(size=self.size)
        if command[0] == "tsk_recover" and command[1:] != ["--version"]:
            (Path(command[-1]) / "a.txt").write_text("x", encoding="utf-8")
        if command[0] == "fls":
            output = "r/r 40-128-1:\t$UsnJrnl:$J\n"
        return subprocess.CompletedProcess(command, 0, output, "")

    def stream_tool(self, command, dest):
        self.commands.append([str(part) for part in command])
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"NTFS" * 200)
        return subprocess.CompletedProcess(command, 0, b"", b"")

    def offsets(self) -> set[tuple[str, ...]]:
        """The arguments from ``-b`` or ``-o`` up to the offset, for every tool that takes one."""
        found = set()
        for command in self.commands:
            if "-o" in command:
                end = command.index("-o") + 2
                found.add((command[0], *command[command.index("-b") if "-b" in command else end - 2 : end]))
        return found

    def test_offset_carries_the_sector_size_of_mmls(self) -> None:
        for size, arguments in ((512, ("-o", "256")), (4096, ("-b", "4096", "-o", "256"))):
            self.size = size
            with self.subTest("raw", size=size):
                self.commands.clear()
                (self.root / "disk.dd").write_bytes(b"x")
                extract_raw_image_to_directory(
                    self.root / "disk.dd", self.root / f"raw{size}", runner=self.run_tool, tool_resolver=lambda name: name
                )
                self.assertEqual(self.offsets(), {("tsk_recover", *arguments), ("fls", *arguments), ("icat", *arguments)})
            with self.subTest("e01", size=size):
                self.commands.clear()
                (self.root / "disk.E01").write_bytes(b"EVF")
                extract_e01_to_directory(
                    self.root / "disk.E01", self.root / f"e01{size}", runner=self.run_tool, stream_runner=self.stream_tool,
                    tool_resolver=lambda name: None if name == "ewfmount" else name,
                )
                self.assertEqual(self.offsets(), {("tsk_recover", *arguments), ("fls", *arguments)})
            with self.subTest("ntfs metadata", size=size):
                self.commands.clear()
                extract_ntfs_metadata(
                    self.root / "disk.dd", self.root / f"meta{size}", runner=self.run_tool, stream_runner=self.stream_tool,
                    tool_resolver=lambda name: name,
                )
                self.assertEqual(self.offsets(), {("fls", *arguments), ("icat", *arguments)})

    def test_a_failed_recovery_checks_the_volume_at_the_offset_mmls_reported(self) -> None:
        self.size = 4096
        source = self.root / "disk.dd"
        source.write_bytes(bytes(256 * self.size + 3) + b"-FVE-FS-" + bytes(501))

        def fail(command):
            if command[0] == "tsk_recover":
                return subprocess.CompletedProcess(command, 1, "", "failed")
            return self.run_tool(command)

        with self.assertRaises(DiskImageExtractionError) as failure:
            extract_raw_image_to_directory(source, self.root / "out", runner=fail, tool_resolver=lambda name: name)
        self.assertEqual(explain_failure(failure.exception)["code"], ENCRYPTED_VOLUME)
        self.assertIn("BitLocker", str(failure.exception))

    def test_a_short_volume_without_a_numbering_gap_still_names_the_cut(self) -> None:
        source = self.root / "disk.dd"
        source.write_bytes(FatBuilder(16, 5000).image()[:-1024])
        with self.assertRaises(DiskImageExtractionError) as failure:
            extract_raw_image_to_directory(
                source, self.root / "out", runner=lambda cmd: subprocess.CompletedProcess(cmd, 1, "", "failed"),
                tool_resolver=lambda name: name,
            )
        self.assertEqual(explain_failure(failure.exception)["code"], INCOMPLETE_IMAGE)

    def test_an_optional_second_look_cannot_discard_a_successful_recovery(self) -> None:
        self.size = 512
        source = self.root / "disk.dd"
        source.write_bytes(bytes(512))
        with mock.patch("rapidtriage.core.disk_image.extraction.RawMediaHandle", side_effect=OSError("busy")):
            result = extract_raw_image_to_directory(source, self.root / "out", runner=self.run_tool, tool_resolver=lambda name: name)
        self.assertEqual((result.extract_dir / "a.txt").read_bytes(), b"x")
        self.assertIn("busy", " ".join(result.warnings))

    def test_printed_commands_carry_the_sector_size(self) -> None:
        source = self.root / "disk.dd"
        source.write_bytes(b"x")
        for size, arguments in ((512, ["-o", "256"]), (4096, ["-b", "4096", "-o", "256"])):
            table = [{"start_sector": 256, "sector_size_bytes": size}]
            for build in (build_raw_split_report_grade_validation_plan, build_virtual_disk_report_grade_validation_plan):
                with self.subTest(build=build.__name__, size=size):
                    plan = build(source, expected_partition_start_sector=256, partition_table=table)
                    commands = {row["id"]: row["command"] for row in plan["validation_commands"]}
                    for name in ("trusted-filesystem-stats", "read-only-recovery"):
                        self.assertIn(" ".join(arguments), " ".join(commands[name]) if isinstance(commands[name], list) else commands[name])
                        self.assertEqual("-b" in str(commands[name]), size == 4096)

    @unittest.skipIf(e01_native.pyewf is None, "pyewf is not installed")
    def test_bitmap_of_an_e01_that_records_4096_byte_sectors(self) -> None:
        """tools/fstools/icat.cpp: ``-o`` counts sectors of the image, for an E01 the size its ``volume`` section states."""
        media = bytes(1 << 20) + VolumeBuilder().build_volume()
        media += bytes(-len(media) % 4096)
        image = self.root / "disk.E01"
        image.write_bytes(ewf_segments(media, sector_size=4096)[0])
        with mock.patch.object(e01_native, "locate_ntfs_partition", return_value={"byte_offset": 1 << 20}), open_unallocated_image(
            image, work_dir=self.root / "work", stream_runner=self.stream_tool, tool_resolver=lambda name: name
        ):
            pass
        self.assertEqual(self.offsets(), {("icat", "-b", "4096", "-o", "256")})


if __name__ == "__main__":
    unittest.main()
