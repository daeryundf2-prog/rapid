"""Dashcam ingest: clips lost, left twice or not read, and failures reported as success."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dashcam_tools import ingest


class TemporaryRootCase(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()

    def clip(self, relative: str, data: bytes = b"video") -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path


class IngestTests(TemporaryRootCase):
    def ingest(self, *sources: Path) -> int:
        def copy(cmd, **_kwargs):
            source, target = Path(cmd[-2]), Path(cmd[-1])
            for path in sorted(source.rglob("*")):
                goal = target / path.relative_to(source)
                if path.is_dir():
                    goal.mkdir(parents=True, exist_ok=True)
                elif not goal.exists():
                    shutil.copy2(path, goal)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        arguments = [item for source in sources for item in ("--src", str(source))]
        with mock.patch.object(ingest.subprocess, "run", side_effect=copy), mock.patch.object(ingest, "run_renamer", return_value=0):
            return ingest.cli([*arguments, "--dest", str(self.root / "dest")])

    def copies(self) -> list[bytes]:
        return sorted(path.read_bytes() for path in (self.root / "dest").rglob("*.mp4"))

    def test_two_cards_with_the_same_folder_name_are_both_kept(self) -> None:
        self.clip("card1/DCIM/REC0001.mp4", b"card one")
        self.clip("card2/DCIM/REC0001.mp4", b"card two")
        self.assertEqual(self.ingest(self.root / "card1" / "DCIM", self.root / "card2" / "DCIM"), 0)
        self.assertEqual(self.copies(), [b"card one", b"card two"])

    def test_failed_copy_from_an_image_is_a_failure(self) -> None:
        extracted = self.clip("extract/REC0001.mp4").parent
        with mock.patch.object(ingest.shutil, "move", side_effect=OSError("disk full")):
            moved, failures = ingest.collect_videos(extracted, self.root / "dest")
        self.assertEqual((moved, failures), (0, 1))

    def test_clip_of_an_image_is_not_left_twice_for_the_renamer(self) -> None:
        image = self.root / "card.E01"
        image.write_bytes(b"EVF")

        def extract(_image: Path, stage: Path) -> Path:
            clip = stage / "_extract" / "DCIM" / "REC0001.mp4"
            clip.parent.mkdir(parents=True)
            clip.write_bytes(b"clip")
            (stage / "_extract" / "gps.log").write_bytes(b"other recovered file")
            return stage / "_extract"

        with mock.patch.object(ingest, "extract_from_e01", side_effect=extract), mock.patch.object(ingest, "run_renamer", return_value=0):
            self.assertEqual(ingest.cli(["--src", str(image), "--dest", str(self.root / "dest")]), 0)
        self.assertEqual(self.copies(), [b"clip"])
        self.assertEqual(len(list((self.root / "dest").rglob("gps.log"))), 1)

    def test_the_partition_table_of_a_card_and_of_a_4k_disk_is_read(self) -> None:
        card = (
            b"DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
            b"      Slot      Start        End          Length       Description\n"
            b"000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n"
            b"001:  -------   0000000000   0000008191   0000008192   Unallocated\n"
            b"002:  000:000   0000008192   0062333951   0062325760   Win95 FAT32 (0x0c)\n"
        )
        disk = (
            b"GUID Partition Table (EFI)\nOffset Sector: 0\nUnits are in 4096-byte sectors\n\n"
            b"004:  000       0000000256   0000100000   0000099745   Basic data partition\n"
        )
        for table, sector in ((card, 8192), (disk, 2048)):
            with self.subTest(sector=sector), mock.patch.object(ingest.subprocess, "check_output", return_value=table):
                self.assertEqual(ingest.mmls_first_filesystem(self.root / "raw"), sector)

    def test_a_clip_the_image_reader_could_not_finish_is_a_failure(self) -> None:
        image = self.root / "card.E01"
        image.write_bytes(b"EVF")
        address = "tsk_fs_file_walk: Error reading sector, Meta: 5 Status: "

        def tool(status: str):
            def run(cmd, **_kwargs):
                errors = ""
                if cmd[0] == "ewfmount":
                    (Path(cmd[-1]) / "ewf1").write_bytes(b"raw")
                if cmd[0] == "tsk_recover":
                    clip = Path(cmd[-1]) / "REC0001.mp4"
                    clip.write_bytes(b"half")
                    errors = f"Error writing file {clip}\nError extracting file from image ({address}{status})\n"
                return subprocess.CompletedProcess(cmd, 0, "", errors)

            return run

        for status, code in (("Allocated", 1), ("Deleted", 0)):
            with (
                self.subTest(status),
                mock.patch.object(ingest, "have", return_value=True),
                mock.patch.object(ingest, "mmls_first_filesystem", return_value=2048),
                mock.patch.object(ingest.subprocess, "run", side_effect=tool(status)),
                mock.patch.object(ingest, "run_renamer", return_value=0),
            ):
                self.assertEqual(ingest.cli(["--src", str(image), "--dest", str(self.root / status)]), code)

    def test_a_clip_missing_after_a_successful_rsync_is_a_failure(self) -> None:
        clip = self.clip("card/DCIM/REC0001.mp4")
        done = subprocess.CompletedProcess(["rsync"], 0, "", "")
        with mock.patch.object(ingest.subprocess, "run", return_value=done), mock.patch.object(ingest, "run_renamer", return_value=0):
            self.assertEqual(ingest.cli(["--src", str(clip.parent), "--dest", str(self.root / "dest")]), 1)

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, "needs a file nobody can open")
    def test_an_unreadable_clip_does_not_stop_the_next_card(self) -> None:
        locked = self.clip("card1/DCIM/REC0001.mp4", b"card one")
        other = self.clip("card2/OTHER/REC0001.mp4", b"card two")
        self.assertEqual(self.ingest(locked.parent), 0)
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o600)
        self.assertEqual(self.ingest(locked.parent, other.parent), 0)
        self.assertEqual(self.copies(), [b"card one", b"card two"])


if __name__ == "__main__":
    unittest.main()
