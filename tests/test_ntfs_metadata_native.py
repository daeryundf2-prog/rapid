"""``ntfs-meta`` without Sleuth Kit: ``$MFT``, ``$UsnJrnl:$J`` and ``$LogFile`` from the built-in reader."""

from __future__ import annotations

import hashlib
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.e01_native import EwfSectorReader
from rapidtriage.core.e01_native.media import RawMediaHandle
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams, NtfsStream
from rapidtriage.core.ntfs_metadata import (
    extract_ntfs_metadata,
    extract_ntfs_metadata_native,
)
from tests import ntfs_volume_gen as gen

JOURNAL = b"".join(bytes([index]) * gen.CLUSTER for index in range(1, 7))
HOLE_CLUSTERS = 5


class _JournalBuilder(gen.VolumeBuilder):
    """Adds ``$Extend\\$UsnJrnl``: ``$J`` starts with a hole and is split over two extension records."""

    split = True
    second_vcn_shift = 0

    def build_volume(self, label: str = "SYNTHETIC") -> bytes:
        first, second = self.alloc(4), self.alloc(2)
        self.write_runs([(first, 4)], JOURNAL[: 4 * gen.CLUSTER])
        self.write_runs([(second, 2)], JOURNAL[4 * gen.CLUSTER :])
        base = self.next_record + 40
        size = HOLE_CLUSTERS * gen.CLUSTER + len(JOURNAL) - 100
        name = gen.resident_attr(0x30, gen.file_name_value(11, "$UsnJrnl", 1, (1, 1, 1, 1)), instance=1)
        limit = gen.resident_attr(0x80, bytes(32), name="$Max", instance=2)
        head = [(None, HOLE_CLUSTERS), (first, 4)]
        if not self.split:
            whole = gen.nonresident_attr(0x80, [*head, (second, 2)], size, name="$J", instance=3)
            self.extra_records[base] = gen.mft_record(base, [name, limit, whole], flags=1)
            return super().build_volume(label)
        vcn = HOLE_CLUSTERS + 4 + self.second_vcn_shift

        def listed(record: int, lowest: int) -> bytes:
            entry = struct.pack("<IHBBQQH", 0x80, 0x20, 2, 0x1A, lowest, gen.file_ref(record), 0) + "$J".encode("utf-16-le")
            return entry.ljust(0x20, b"\x00")

        listing = gen.resident_attr(0x20, listed(base + 2, vcn) + listed(base + 1, 0), instance=4)
        self.extra_records[base] = gen.mft_record(base, [listing, name, limit], flags=1)
        for number, runs, lowest, stated in ((base + 1, head, 0, size), (base + 2, [(second, 2)], vcn, 0)):
            part = gen.nonresident_attr(0x80, runs, stated, name="$J", lowest_vcn=lowest)
            self.extra_records[number] = gen.mft_record(number, [part], flags=1, base=gen.file_ref(base))
        return super().build_volume(label)


class NativeNtfsMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()

    def extract(self, builder: gen.VolumeBuilder, **options: bool) -> dict[str, object]:
        image = self.base / "disk.raw"
        gen.build_disk_image(image, bulk_files=5, bulk_dirs=1, builder=builder)
        return extract_ntfs_metadata_native(image, self.base / "meta", **options)

    def test_split_journal_without_its_leading_hole(self) -> None:
        for split in (True, False):
            with self.subTest(split=split):
                builder = _JournalBuilder(3)
                builder.split = split
                manifest = self.extract(builder)
                self.assertEqual((manifest["extraction_status"], manifest["skipped"]), ("complete", []))
                journal = manifest["outputs"]["usn_journal"]
                content = Path(journal["path"]).read_bytes()
                self.assertEqual(content, JOURNAL[:-100])
                self.assertEqual(journal["sha256"], hashlib.sha256(content).hexdigest())
                self.assertEqual(journal["first_stored_offset"], HOLE_CLUSTERS * gen.CLUSTER)
                self.assertEqual(Path(manifest["outputs"]["mft"]["path"]).read_bytes()[:4], b"FILE")
                self.assertEqual(manifest["outputs"]["logfile"]["size_bytes"], 64 * 1024)

    def test_whole_journal_keeps_logical_offsets(self) -> None:
        manifest = self.extract(_JournalBuilder(3), sparse_journal=False)
        content = Path(manifest["outputs"]["usn_journal"]["path"]).read_bytes()
        self.assertEqual(content, bytes(HOLE_CLUSTERS * gen.CLUSTER) + JOURNAL[:-100])

    def test_missing_journal_part_is_said_and_the_rest_is_kept(self) -> None:
        builder = _JournalBuilder(3)
        builder.second_vcn_shift = 1
        manifest = self.extract(builder)
        self.assertEqual(manifest["extraction_status"], "partial")
        self.assertEqual({item["target"] for item in manifest["skipped"]}, {"usn_journal"})
        self.assertIn("이어지지 않습니다", manifest["skipped"][0]["reason"])
        self.assertEqual(set(manifest["outputs"]), {"mft", "logfile", "boot"})
        self.assertFalse((self.base / "meta" / "UsnJrnl_J.bin").exists())

    def test_volume_without_a_journal(self) -> None:
        manifest = self.extract(gen.VolumeBuilder(3))
        self.assertEqual(manifest["extraction_status"], "partial")
        self.assertIn("$UsnJrnl이 없습니다", manifest["skipped"][0]["reason"])

    def test_cut_image_names_the_incomplete_stream(self) -> None:
        image = self.base / "disk.raw"
        builder = _JournalBuilder(3)
        gen.build_disk_image(image, bulk_files=5, bulk_dirs=1, builder=builder)
        data = image.read_bytes()
        cut = data.index(JOURNAL[4 * gen.CLUSTER : 4 * gen.CLUSTER + 4096]) + 100
        whole = extract_ntfs_metadata_native(image, self.base / "whole")
        image.write_bytes(data[:cut])
        manifest = extract_ntfs_metadata_native(image, self.base / "meta")
        reasons = [entry["incomplete_reason"] for entry in manifest["outputs"].values() if "incomplete_reason" in entry]
        reasons += [item["reason"] for item in manifest["skipped"]]
        self.assertTrue(reasons)
        self.assertEqual(whole["extraction_status"], "complete")

    def test_a_size_larger_than_the_volume_never_fills_the_disk(self) -> None:
        image = self.base / "disk.raw"
        builder = _JournalBuilder(3)
        builder.split = False
        gen.build_disk_image(image, bulk_files=5, bulk_dirs=1, builder=builder)
        forged = 8 << 30
        volume = NtfsMetadataStreams(EwfSectorReader(RawMediaHandle(image), base=gen.PARTITION_SECTOR * gen.SECTOR))
        limit = volume._stored_limit
        hole = NtfsStream(forged, 0, None, ((None, forged // gen.CLUSTER),))
        repeated = NtfsStream(forged, forged, None, ((1, 4),) * (forged // (4 * gen.CLUSTER)))
        for name, stream in (("hole", hole), ("repeated", repeated)):
            with self.subTest(name):
                entry = volume.copy_stream(stream, self.base / name)
                self.assertEqual(entry["size_bytes"], limit)
                self.assertEqual((self.base / name).stat().st_size, limit)
                self.assertIn("볼륨 크기", entry["incomplete_reason"])
        volume.mft_size = volume._mft_valid = 1 << 60
        self.assertLessEqual(sum(1 for _ in volume.iter_records()), limit // volume.record_size)
        self.assertIsNotNone(volume.find_usn_journal())

    def test_sleuth_kit_copies_stop_at_the_volume_size(self) -> None:
        image = self.base / "volume.raw"
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        struct.pack_into("<HB", boot, 0x0B, 512, 8)
        struct.pack_into("<Q", boot, 0x28, 255)
        struct.pack_into("<QQ", boot, 0x30, 4, 8)
        boot[0x40] = 0xF6
        image.write_bytes(bytes(boot) + bytes(255 * 512))

        def runner(command):
            output = "r/r 37-128-3:\t$UsnJrnl:$J\n" if command[0] == "fls" else ""
            return subprocess.CompletedProcess(command, 0 if command[0] != "mmls" else 1, output, "")

        def stream_runner(command, output_path: Path):
            output_path.write_bytes(bytes(boot) if command[-1] == "7" else b"FILE" + bytes(1024 * 1024))
            return subprocess.CompletedProcess(command, 0, b"", b"")

        manifest = extract_ntfs_metadata(
            image, self.base / "meta", runner=runner, stream_runner=stream_runner, tool_resolver=lambda name: name
        )
        for target in ("mft", "usn_journal", "logfile"):
            with self.subTest(target):
                entry = manifest["outputs"][target]
                self.assertLessEqual(entry["size_bytes"], 256 * 512)
                self.assertIn("볼륨 크기", entry["incomplete_reason"])
        self.assertEqual(manifest["extraction_status"], "partial")


if __name__ == "__main__":
    unittest.main()
