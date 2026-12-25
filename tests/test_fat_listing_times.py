"""File times of FAT, exFAT and ISO 9660 volumes extracted with Sleuth Kit: as the built-in reader gives them, never as UTC."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import e01, e01_native
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01.contract import E01_STAGE_CHECKPOINT_NAME
from rapidtriage.core.e01.external_extraction import EWFMOUNT_STRATEGY
from rapidtriage.core.e01.gap_stage import GAP_STAGE_NAME
from rapidtriage.core.extraction_failures import (
    classify_listing_entry,
    parse_fls_listing_bytes,
)
from rapidtriage.core.extraction_failures.deleted_listing import deleted_log_path
from rapidtriage.core.extraction_failures.stage_files import (
    E01_STAGE_STATUS_NAME,
    FLS_LISTING_NAME,
    ZERO_BYTE_LISTING_NAME,
)
from rapidtriage.core.extraction_failures.stored_times import FAT_TIMES_NAME
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.timeline.file_events import extract_file_events
from tests.fat_volume_gen import ExfatBuilder, FatBuilder, Placed, mbr
from tests.test_rapidtriage_extraction_gaps import fls_row

NONE = "0000-00-00 00:00:00 (UTC)"
TIME_FIELDS = ("fs_modified_at", "fs_accessed_at", "fs_created_at", "fs_changed_at", "fs_timezone", "is_deleted")


def timed_row(meta: str, name: str, size: int, *times: str) -> bytes:
    return f"{meta}:\t{name}\t{chr(9).join(times)}\t{size}\t0\t0\n".encode()


class FatImage:
    """One volume behind an MBR, and what ``fls -r -p -l -z UTC`` of Sleuth Kit 4.14 prints for it."""

    def __init__(self, volume: FatBuilder | ExfatBuilder, **zone: int | None) -> None:
        self.volume = volume
        exfat = isinstance(volume, ExfatBuilder)
        # WHY: Sleuth Kit adds 10 ms units of FAT creation times as whole seconds; the fixture stores 150 of them.
        times = ("2024-05-01 12:34:56 (UTC)", "2024-05-01 00:00:00 (UTC)", NONE, f"2024-05-01 12:34:5{6 if exfat else 7} (UTC)")
        rows = []
        for name, data, deleted in (("note.txt", b"invoice", False), ("zero.txt", b"", False), ("gone.txt", b"old", True)):
            placed = volume.add(volume.root, name, data, deleted=deleted, **zone)
            rows.append(timed_row(f"r/r {'* ' if deleted else ''}{self.inode(placed)}", name, len(data), *times))
        if exfat:
            rows.append(timed_row("r/r 259", "CARD (Volume Label Entry)", 0, *[NONE] * 4))
        rows += [timed_row(f"v/v {90_000 + index}", name, 512, *[NONE] * 4) for index, name in enumerate(("$MBR", "$FAT1"))]
        self.listing = b"".join(rows)
        self.disk = mbr([(7 if exfat else 6, volume.image())])

    def inode(self, placed: Placed) -> int:
        """tsk_fatfs.h: entries are numbered from 3, from the FAT12/16 root or else from the cluster heap."""
        folder = placed.folder
        start = (folder.clusters[0] - 2) * self.volume.cluster_size if folder.clusters else 0
        return 3 + (start + placed.entry) // 32


def images() -> dict[str, FatImage]:
    return {
        "FAT12": FatImage(FatBuilder(12, 2000)),
        "FAT16": FatImage(FatBuilder(16, 9000)),
        "FAT32": FatImage(FatBuilder(32, 70_000)),
        "exFAT +09:00": FatImage(ExfatBuilder(3000, label="CARD"), offset_minutes=540),
        "exFAT -03:30": FatImage(ExfatBuilder(3000, label="CARD"), offset_minutes=-210),
        "exFAT without offset": FatImage(ExfatBuilder(3000, label="CARD"), offset_minutes=None),
    }


class FatListingTimeTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def tool(self, command) -> subprocess.CompletedProcess[str]:
        output = ""
        if command[1:] == ["--version"]:
            output = f"{command[0]} 1.0"
        elif command[0] == "mmls":
            output = "Units are in 512-byte sectors\n002:  000:000   0000000064   0000090000   0000089937   DOS FAT16 (0x06)\n"
        elif command[0] == "tsk_recover":
            (Path(command[-1]) / "note.txt").write_bytes(b"invoice")
            (Path(command[-1]) / "gone.txt").write_bytes(b"old")
        return subprocess.CompletedProcess(command, 0, output, "")

    def extract(self, image: FatImage, name: str, *, tools: bool = True):
        source = self.root / name
        if not source.is_file():
            source.write_bytes(image.disk)

        def stream(command, dest: Path) -> subprocess.CompletedProcess:
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            Path(dest).write_bytes(image.listing if command[0] == "fls" else b"")
            return subprocess.CompletedProcess(command, 0, b"", "")

        resolver = (lambda tool: None if tool == "ewfmount" else f"/usr/bin/{tool}") if tools else (lambda _tool: None)
        stage = self.root / f"{name}-{'tsk' if tools else 'built-in'}"
        options = {"runner": self.tool, "stream_runner": stream, "tool_resolver": resolver}
        if source.suffix == ".E01":
            return e01.extract_e01_to_directory(source, stage, engine="external", **options)
        return extract_raw_image_to_directory(source, stage, **options)

    def times(self, root: Path) -> dict[str, tuple[object, ...]]:
        payload = run_files_scan(root, categories=["documents"], inventory_all_files=True)
        # WHY: the built-in reader puts a number before the name of a deleted evidence file.
        rows = {Path(row["path"]).name.rpartition("-")[2]: row for row in (*payload["candidates"], *payload["inventory"])}
        return {name: tuple(rows[name].get(field) or None for field in TIME_FIELDS) for name in ("note.txt", "zero.txt", "gone.txt")}

    def test_both_ways_of_extraction_give_the_same_times_and_zone(self) -> None:
        for number, (label, image) in enumerate(images().items()):
            expected = self.times(self.extract(image, f"disk{number}.dd", tools=False).extract_dir)
            self.assertEqual(expected["note.txt"][4], None if "+09" in label or "-03" in label else "local-unknown")
            with self.subTest(label, image="raw"):
                self.assertEqual(self.times(self.extract(image, f"disk{number}.dd").extract_dir), expected)
            with (
                self.subTest(label, image="E01"),
                mock.patch.object(e01_native.media, "is_ewf_file", return_value=True),
                mock.patch.object(e01_native.media, "pyewf", object()),
                mock.patch.object(e01_native.media, "open_ewf_segments", lambda paths: e01_native.RawMediaHandle(*paths)),
            ):
                self.assertEqual(self.times(self.extract(image, f"disk{number}.E01").extract_dir), expected)

    def test_an_access_day_is_no_moment_in_the_timeline(self) -> None:
        root = self.extract(images()["FAT16"], "card.dd").extract_dir
        payload = run_files_scan(root, categories=["documents"], inventory_all_files=True)
        events = [event for event in extract_file_events({"candidates": payload["candidates"]}, root) if event["path"].endswith("note.txt")]
        self.assertEqual({event["timezone"] for event in events}, {"local-unknown"})
        self.assertIn("날짜만 기록됨", next(event["summary"] for event in events if event["timestamp_kind"] == "accessed"))

    def test_results_of_earlier_versions_do_not_keep_the_wrong_zone(self) -> None:
        for label in ("FAT16", "exFAT +09:00"):
            image = images()[label]
            name = f"{label[:4]}.dd"
            root = self.extract(image, name).extract_dir
            expected = self.times(root)
            zero_path = root.parent / ZERO_BYTE_LISTING_NAME
            older = json.loads(zero_path.read_text(encoding="utf-8"))
            older["files"][0]["timestamps"] = {"mtime": "2024-05-01T12:34:56+00:00", "atime": "2024-05-01T00:00:00+00:00"}
            zero_path.write_text(json.dumps(older), encoding="utf-8")
            (root.parent / FAT_TIMES_NAME).unlink(missing_ok=True)
            deleted_log = deleted_log_path(root.parent)
            header, gone = map(json.loads, deleted_log.read_text(encoding="utf-8").splitlines())
            self.assertEqual((gone["modified"], gone.pop("timezone")), ("2024-05-01T12:34:56", "local-unknown"))
            gone["modified"] += "+00:00"
            deleted_log.write_text(f"{json.dumps(header)}\n{json.dumps(gone)}\n", encoding="utf-8")
            with self.subTest(label, image="gone"):
                for row in self.times(root).values():
                    self.assertEqual((row[0], row[1], row[4]), ("2024-05-01T12:34:56", "2024-05-01", "local-unknown"))
            with self.subTest(label, image="there"):
                self.assertEqual(self.times(self.extract(image, name).extract_dir), expected)

    def test_a_resume_after_a_failed_gap_stage_reads_the_zone_from_the_image(self) -> None:
        """The raw stream of an ``ewfmount`` run is gone when it is resumed, so the gap stage cannot run again; the image is there."""
        image = images()["exFAT +09:00"]
        with (
            mock.patch.object(e01_native.media, "is_ewf_file", return_value=True),
            mock.patch.object(e01_native.media, "pyewf", object()),
            mock.patch.object(e01_native.media, "open_ewf_segments", lambda paths: e01_native.RawMediaHandle(*paths)),
        ):
            first = self.extract(image, "card.E01")
            expected = self.times(first.extract_dir)
            checkpoint_path = first.stage_dir / E01_STAGE_CHECKPOINT_NAME
            checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            checkpoint["mount_strategy"] = EWFMOUNT_STRATEGY
            checkpoint["stages"][GAP_STAGE_NAME] = {"status": "failed", "error": "OSError: disk full"}
            checkpoint_path.write_text(json.dumps(checkpoint), encoding="utf-8")
            (first.stage_dir / FAT_TIMES_NAME).unlink()
            resumed = self.extract(image, "card.E01")
        self.assertTrue(resumed.resume_status["resumed_from_checkpoint"])
        self.assertTrue((first.stage_dir / FAT_TIMES_NAME).is_file())
        self.assertEqual(self.times(resumed.extract_dir), expected)
        self.assertTrue(any("확인하지 못했습니다" in text and "disk full" in text for text in resumed.warnings), resumed.warnings)

    def test_an_image_that_cannot_be_read_again_is_said_and_its_zone_left_open(self) -> None:
        with mock.patch("rapidtriage.core.e01.fat_times.open_image_media", side_effect=OSError("cut")):
            result = self.extract(images()["exFAT +09:00"], "card.dd")
        self.assertEqual(self.times(result.extract_dir)["note.txt"][4], "local-unknown")
        self.assertTrue([note for note in result.recovered_root_manifest["extraction_notes_ko"] if "시간대" in note and "cut" in note])

    def test_iso_9660_times_have_no_zone_and_other_volumes_stay_utc(self) -> None:
        """tsk/fs/iso9660.c takes the recorded offset out of no time and gives a file its creation time only."""
        stored = "2024-05-01 12:34:56 (UTC)"
        for label, row, expected in (
            ("ISO 9660", timed_row("r/r 1", "note.txt", 7, NONE, NONE, NONE, stored), (None, "2024-05-01T12:34:56", "local-unknown")),
            ("ext4", timed_row("r/r 12", "note.txt", 7, stored, stored, stored, stored), ("2024-05-01T12:34:56+00:00",) * 2 + (None,)),
            ("NTFS", fls_row("r/r 64-128-1", "note.txt", 7, ts=stored), ("2024-05-01T12:34:56+00:00",) * 2 + (None,)),
        ):
            with self.subTest(label):
                root = self.root / label / "fs"
                root.mkdir(parents=True)
                (root / "note.txt").write_bytes(b"invoice")
                (root.parent / E01_STAGE_STATUS_NAME).write_text("{}", encoding="utf-8")
                (root.parent / FLS_LISTING_NAME).write_bytes(row)
                (root.parent / "extraction-inode-map.jsonl").write_text(
                    json.dumps({"relative_path": "note.txt", "inode": parse_fls_listing_bytes(row)[0].inode}) + "\n", encoding="utf-8"
                )
                payload = run_files_scan(root, categories=["documents"], inventory_all_files=True)
                (found,) = (*payload["candidates"], *payload["inventory"])
                self.assertEqual((found["fs_modified_at"], found["fs_created_at"], found.get("fs_timezone")), expected)


class VolumeStructureTests(unittest.TestCase):
    def test_structures_of_a_volume_are_no_empty_files(self) -> None:
        stored = "2024-05-01 12:34:56 (UTC)"
        for meta, name, time, expected in (
            ("r/r 259", "CARD (Volume Label Entry)", NONE, "metafile"),
            ("r/r 3", "MY CARD     (Volume Label Entry)", stored, "metafile"),
            ("r/r 5", "$BadBlockFile", NONE, "metafile"),
            ("r/r 5", "$BadBlockFile", stored, "zero-byte"),
            ("r/r 50", "Users/$BadBlockFile", NONE, "zero-byte"),
            ("r/r 50-128-1", "$BadBlockFile", NONE, "zero-byte"),
            ("r/r 50", "notes.txt", NONE, "zero-byte"),
        ):
            with self.subTest(meta=meta, name=name, time=time):
                (entry,) = parse_fls_listing_bytes(timed_row(meta, name, 0, *[time] * 4))
                self.assertEqual(classify_listing_entry(entry), expected)


if __name__ == "__main__":
    unittest.main()
