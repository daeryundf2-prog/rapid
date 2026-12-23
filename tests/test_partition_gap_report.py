"""Partition-gap check: sectors outside every partition of a disk image (MBR/GPT), with/without data.

Builds small synthetic raw images (no real evidence) directly with ``struct``, one MBR-partitioned
and one GPT-partitioned, and exercises ``e01_native.compute_partition_gaps`` /
``format_partition_gap_lines`` against them.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_native

SECTOR = 512


def _mbr_image(total_sectors: int, *, part_start: int, part_count: int, part_type: int = 0x07) -> bytearray:
    data = bytearray(SECTOR * total_sectors)
    struct.pack_into("<B", data, 0x1BE + 4, part_type)
    struct.pack_into("<II", data, 0x1BE + 8, part_start, part_count)
    struct.pack_into("<H", data, 510, 0xAA55)
    return data


def _gpt_image(total_sectors: int, *, part_start: int, part_count: int) -> bytearray:
    data = bytearray(SECTOR * total_sectors)
    # WHY: a protective MBR precedes the GPT header on real evidence images, so the sector-34 gap is realistic.
    struct.pack_into("<B", data, 0x1BE + 4, 0xEE)
    struct.pack_into("<II", data, 0x1BE + 8, 1, total_sectors - 1)
    struct.pack_into("<H", data, 510, 0xAA55)

    first_usable, last_usable = 34, total_sectors - 35
    header = bytearray(SECTOR)
    header[0:8] = e01_native.GPT_HEADER_SIGNATURE
    struct.pack_into("<I", header, 8, 0x00010000)
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<Q", header, 24, 1)
    struct.pack_into("<Q", header, 32, total_sectors - 1)
    struct.pack_into("<Q", header, 40, first_usable)
    struct.pack_into("<Q", header, 48, last_usable)
    struct.pack_into("<QII", header, 72, 2, 128, 128)
    data[SECTOR : 2 * SECTOR] = header

    entry = bytearray(128)
    entry[0:16] = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
    entry[16:32] = uuid.uuid4().bytes_le
    struct.pack_into("<QQ", entry, 32, part_start, part_start + part_count - 1)
    data[2 * SECTOR : 2 * SECTOR + 128] = entry
    return data, first_usable, last_usable


class MbrGapTests(unittest.TestCase):
    def test_gap_with_data_and_gap_with_zeros(self) -> None:
        total_sectors = 300
        data = _mbr_image(total_sectors, part_start=100, part_count=50)
        # WHY: a non-zero byte at sector 10 is the synthetic evidence the gap-data scan must find.
        data[10 * SECTOR + 5] = 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.dd"
            path.write_bytes(data)
            handle = e01_native.RawMediaHandle(path)
            try:
                partitions, sector_size = e01_native.native_partition_table(handle)
            finally:
                handle.close()
            self.assertEqual(sector_size, SECTOR)
            self.assertEqual(len(partitions), 1)
            gaps = e01_native.compute_partition_gaps(path, partitions, sector_size)

        self.assertEqual(len(gaps), 2)
        before, after = gaps
        self.assertEqual((before["start_sector"], before["sector_count"]), (1, 99))
        self.assertTrue(before["has_data"])
        self.assertEqual(before["nonzero_sector_count"], 1)
        self.assertEqual(before["first_nonzero_sector"], 10)
        self.assertEqual(before["last_nonzero_sector"], 10)

        self.assertEqual((after["start_sector"], after["sector_count"]), (150, 150))
        self.assertFalse(after["has_data"])
        self.assertEqual(after["nonzero_sector_count"], 0)
        self.assertIsNone(after["first_nonzero_sector"])

        lines = e01_native.format_partition_gap_lines(gaps)
        self.assertEqual(len(lines), 2)
        self.assertIn("데이터 있음", lines[0])
        self.assertIn("0 아닌 섹터 1개", lines[0])
        self.assertIn("데이터 없음", lines[1])

    def test_no_partition_table_yields_no_gaps(self) -> None:
        # WHY: a whole-media volume image has no MBR/GPT table, so no evidence sectors sit outside its one extent.
        total_sectors = 20
        data = bytearray(SECTOR * total_sectors)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "volume.dd"
            path.write_bytes(data)
            handle = e01_native.RawMediaHandle(path)
            try:
                partitions, sector_size = e01_native.native_partition_table(handle)
            finally:
                handle.close()
            gaps = e01_native.compute_partition_gaps(path, partitions, sector_size)
        self.assertEqual(gaps, [])
        self.assertEqual(e01_native.format_partition_gap_lines(gaps), [])


class GptGapTests(unittest.TestCase):
    def test_reserved_head_gap_matches_reference_wording(self) -> None:
        total_sectors = 4096
        data, first_usable, last_usable = _gpt_image(total_sectors, part_start=2048, part_count=last_sector_count(total_sectors))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.dd"
            path.write_bytes(data)
            handle = e01_native.RawMediaHandle(path)
            try:
                partitions, sector_size = e01_native.native_partition_table(handle)
            finally:
                handle.close()
            self.assertEqual(len(partitions), 1)
            gaps = e01_native.compute_partition_gaps(path, partitions, sector_size)

        self.assertEqual(len(gaps), 1)
        gap = gaps[0]
        self.assertEqual(gap["start_sector"], 34)
        self.assertEqual(gap["start_sector"] + gap["sector_count"] - 1, 2047)
        self.assertFalse(gap["has_data"])
        self.assertAlmostEqual(gap["size_bytes"] / 1024, 1007.0, places=1)

        lines = e01_native.format_partition_gap_lines(gaps)
        self.assertEqual(lines, ["파티션 밖 영역 섹터 34–2047 (1007.0 KB): 빈 영역 — 데이터 없음"])


def last_sector_count(total_sectors: int) -> int:
    last_usable = total_sectors - 35
    return last_usable - 2048 + 1


class ReportedRangeTests(unittest.TestCase):
    """The report covers the whole disk and says "empty" only about sectors it has read."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def facts(self, image: Path, partitions: list[dict[str, object]] | None = None) -> dict[str, object]:
        if partitions is None:
            with e01_native.open_image_media(image) as (handle, _kind):
                partitions, _sector = e01_native.native_partition_table(handle)
        return e01_native.partition_gap_facts(image, partitions)

    def test_split_raw_image_is_read_to_its_last_part(self) -> None:
        data = _mbr_image(300, part_start=100, part_count=50)
        data[250 * SECTOR] = 0xFF
        for number in range(3):
            (self.root / f"disk.{number + 1:03d}").write_bytes(data[number * 100 * SECTOR : (number + 1) * 100 * SECTOR])
        for selected in ("disk.001", "disk.002"):
            with self.subTest(selected):
                gaps = self.facts(self.root / selected)["gaps"]
                self.assertEqual(
                    [(gap["start_sector"], gap["sector_count"], gap["first_nonzero_sector"]) for gap in gaps],
                    [(1, 99, None), (150, 150, 250)],
                )

    def test_volume_image_has_no_area_outside_its_filesystem(self) -> None:
        """The row fsstat gives for a volume without a partition table covers the whole image."""
        image = self.root / "volume.dd"
        image.write_bytes(b"\x55" * (40 * SECTOR))
        row = {"start_sector": 0, "sector_count": 0, "sector_size_bytes": SECTOR, "size_bytes": 0, "whole_volume_filesystem": True}
        self.assertEqual(self.facts(image, [row])["lines"], [])

    def test_sectors_past_the_end_of_a_cut_image_are_not_called_empty(self) -> None:
        image = self.root / "cut.dd"
        data = _mbr_image(300, part_start=100, part_count=50)
        image.write_bytes(data[: 120 * SECTOR])
        partitions = [{"start_sector": start, "sector_count": 50, "sector_size_bytes": SECTOR} for start in (100, 200)]
        facts = self.facts(image, partitions)
        before, between = facts["gaps"]
        self.assertEqual((before["has_data"], before["unread_sector_count"]), (False, 0))
        self.assertEqual((between["start_sector"], between["has_data"], between["unread_sector_count"]), (150, None, 50))
        self.assertIn("데이터 없음", facts["lines"][0])
        self.assertNotIn("데이터 없음", facts["lines"][1])
        self.assertIn("읽지 못한 섹터 50개", facts["lines"][1])

    def test_unreadable_chunk_keeps_the_rest_of_the_report(self) -> None:
        """libewf raises for a chunk it cannot decode; only the sectors of that read are unknown."""
        image = self.root / "disk.dd"
        data = _mbr_image(300, part_start=100, part_count=50)
        data[5 * SECTOR] = data[299 * SECTOR] = 0xFF
        image.write_bytes(data)
        read = e01_native.RawMediaHandle.read

        def damaged(handle: object, size: int = -1) -> bytes:
            if handle._position // SECTOR == 41:
                raise OSError("unable to read chunk")
            return read(handle, size)

        with patch.object(e01_native.RawMediaHandle, "read", damaged), patch.object(e01_native.partition_gaps, "GAP_SCAN_CHUNK_SECTORS", 40):
            facts = self.facts(image)
        before, after = facts["gaps"]
        self.assertEqual((before["has_data"], before["nonzero_sector_count"], before["unread_sector_count"]), (True, 1, 40))
        self.assertEqual((after["last_nonzero_sector"], after["unread_sector_count"]), (299, 0))

    def test_extended_boot_records_are_table_structures(self) -> None:
        """The record before each logical drive is part of the partition table, as the MBR in sector 0 is."""
        data = _mbr_image(400, part_start=100, part_count=300, part_type=0x05)
        for record, start, count in ((100, 10, 90), (200, 10, 190)):
            data[record * SECTOR : (record + 1) * SECTOR] = _mbr_image(1, part_start=start, part_count=count)
        struct.pack_into("<B", data, 100 * SECTOR + 0x1CE + 4, 0x05)
        struct.pack_into("<II", data, 100 * SECTOR + 0x1CE + 8, 100, 200)
        data[205 * SECTOR] = 0xFF
        image = self.root / "logical.dd"
        image.write_bytes(data)
        self.assertEqual(
            [(gap["start_sector"], gap["sector_count"], gap["first_nonzero_sector"]) for gap in self.facts(image)["gaps"]],
            [(1, 109, None), (200, 10, 205)],
        )

    def test_sectors_after_the_backup_gpt_are_reported(self) -> None:
        """UEFI 5.3.1: the backup header is the last sector of the disk; a copy to a larger disk leaves more behind it."""
        data, _first, last_usable = _gpt_image(4096, part_start=34, part_count=4096 - 35 - 34 + 1)
        image = self.root / "grown.dd"
        image.write_bytes(bytes(data) + bytes(100 * SECTOR) + b"\x01" * SECTOR + bytes(99 * SECTOR))
        self.assertEqual(last_usable, 4061)
        self.assertEqual(
            [(gap["start_sector"], gap["sector_count"], gap["first_nonzero_sector"]) for gap in self.facts(image)["gaps"]],
            [(4096, 200, 4196)],
        )

    def test_ex01_container_is_never_read_as_a_raw_disk(self) -> None:
        """EWF version 2 (libyal, EWF2 format specification 3.1): an Ex01 file starts with 45 56 46 32 0D 0A 81 00."""
        image = self.root / "disk.Ex01"
        data = _mbr_image(300, part_start=100, part_count=50)
        data[:8] = b"EVF2\r\n\x81\x00"
        data[10 * SECTOR] = 0xFF
        image.write_bytes(data)
        self.assertTrue(e01_native.media.is_ewf_file(image))
        facts = self.facts(image, [{"start_sector": 100, "sector_count": 50, "sector_size_bytes": SECTOR}])
        self.assertEqual((facts["gaps"], facts["lines"]), ([], []))
        self.assertTrue(facts["error"])


if __name__ == "__main__":
    unittest.main()
