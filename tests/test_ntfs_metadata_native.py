"""``ntfs-meta`` without Sleuth Kit: ``$MFT``, ``$UsnJrnl:$J`` and ``$LogFile`` from the built-in reader."""

from __future__ import annotations

import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.e01_native import NativeImageError, dump_boot_sector
from rapidtriage.core.ntfs_metadata import extract_ntfs_metadata_native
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

    def test_metadata_outputs_cannot_replace_the_image_or_one_of_its_parts(self) -> None:
        data = _JournalBuilder().build_volume()
        image = self.base / "MFT.bin"
        image.write_bytes(data)
        with self.assertRaises(NativeImageError):
            extract_ntfs_metadata_native(image, self.base)
        self.assertEqual(image.read_bytes(), data)
        self.assertFalse((self.base / "$Boot").exists())
        first, last = self.base / "disk.001", self.base / "disk.002"
        first.write_bytes(data[:len(data) // 2])
        last.write_bytes(data[len(data) // 2:])
        with self.assertRaises(NativeImageError):
            dump_boot_sector(first, last)
        self.assertEqual(first.read_bytes() + last.read_bytes(), data)

    def test_a_case_alias_of_the_first_part_still_protects_the_last(self) -> None:
        data = _JournalBuilder().build_volume()
        first, last = self.base / "Disk.001", self.base / "Disk.002"
        first.write_bytes(data[:len(data) // 2])
        last.write_bytes(data[len(data) // 2:])
        alias = self.base / "disk.001"
        if not alias.exists():
            self.skipTest("requires case-insensitive storage")
        with self.assertRaises(NativeImageError):
            dump_boot_sector(alias, last)
        self.assertEqual(first.read_bytes() + last.read_bytes(), data)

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

    def test_a_reused_extension_record_is_not_part_of_the_journal(self) -> None:
        builder = _JournalBuilder()
        base = builder.next_record + 40
        whole = builder.build_volume()
        extension = whole.rindex(struct.pack("<Q", gen.file_ref(base))) - 0x20
        self.assertEqual(whole[extension : extension + 4], b"FILE")
        for field, data in (
            (0x10, struct.pack("<H", 2)),
            (0x16, bytes(2)),
            (0x20, struct.pack("<Q", gen.file_ref(base + 9))),
            (0x20, struct.pack("<Q", gen.file_ref(base, 2))),
        ):
            with self.subTest(field=field, data=data):
                image = self.base / "disk.raw"
                at = extension + field
                image.write_bytes(whole[:at] + data + whole[at + len(data):])
                manifest = extract_ntfs_metadata_native(image, self.base / "meta")
                self.assertEqual(manifest["extraction_status"], "partial")
                self.assertEqual(set(manifest["outputs"]), {"mft", "logfile", "boot"})
                self.assertIn("확장 레코드", manifest["skipped"][0]["reason"])
                self.assertFalse((self.base / "meta" / "UsnJrnl_J.bin").exists())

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


if __name__ == "__main__":
    unittest.main()
