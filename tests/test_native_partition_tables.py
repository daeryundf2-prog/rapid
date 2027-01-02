"""MBR, extended and GPT partition tables of the native image reader, built from the published layouts."""

from __future__ import annotations

import io
import struct
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.e01_native import extraction
from rapidtriage.core.e01_native.partitions import select_native_partition
from tests.disc_volume_gen import UdfDisc
from tests.ntfs_volume_gen import VolumeBuilder

BASIC_DATA = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"


class Media(io.BytesIO):
    """An opened image: the part of the pyewf handle interface the reader uses."""

    def __init__(self, data: bytes, sector: int = 512) -> None:
        super().__init__(data)
        self.bytes_per_sector = sector

    def get_media_size(self) -> int:
        return len(self.getbuffer())


def mbr_entry(kind: int, start: int, count: int, *, active: bool = False) -> bytes:
    return struct.pack("<B3sB3sII", 0x80 if active else 0, b"\xfe\xff\xff", kind, b"\xfe\xff\xff", start, count)


def boot_record(*entries: bytes) -> bytes:
    return bytes(446) + b"".join(entries).ljust(64, b"\0") + b"\x55\xaa"


def disk(sectors: int, parts: dict[int, bytes], sector: int = 512) -> bytes:
    data = bytearray(sectors * sector)
    for start, content in parts.items():
        data[start * sector : start * sector + len(content)] = content
    return bytes(data)


def rows(media: Media) -> list[tuple[object, ...]]:
    table, _sector = e01_native.native_partition_table(media)
    return [(row["partition_number"], row["start_sector"], row["sector_count"], row["description"]) for row in table]


class LogicalPartitionTests(unittest.TestCase):
    """An EBR holds one logical drive (relative to the EBR) and a link (relative to the extended partition)."""

    def test_logical_drives_are_listed(self) -> None:
        for link in (0x05, 0x0F):
            with self.subTest(link=link):
                image = disk(4000, {
                    0: boot_record(mbr_entry(0x07, 63, 900, active=True), mbr_entry(0x0F, 1000, 3000)),
                    1000: boot_record(mbr_entry(0x07, 63, 937), mbr_entry(link, 1000, 1000)),
                    2000: boot_record(mbr_entry(0x0B, 63, 437), mbr_entry(link, 1500, 1500)),
                    2500: boot_record(mbr_entry(0x83, 2, 1498)),
                })
                self.assertEqual(rows(Media(image)), [
                    (0, 63, 900, "NTFS / exFAT"), (4, 1063, 937, "NTFS / exFAT"),
                    (5, 2063, 437, "Win95 FAT32"), (6, 2502, 1498, "Linux filesystem"),
                ])

    def test_damaged_chain_keeps_the_drives_before_it(self) -> None:
        first = boot_record(mbr_entry(0x07, 63, 937), mbr_entry(0x05, 1000, 1000))
        for name, second in (("no signature", bytes(512)), ("loop", boot_record(mbr_entry(0x0B, 63, 900), mbr_entry(0x05, 0, 1000)))):
            with self.subTest(name):
                image = disk(4000, {0: boot_record(mbr_entry(0x05, 1000, 3000)), 1000: first, 2000: second})
                self.assertEqual(rows(Media(image))[0], (4, 1063, 937, "NTFS / exFAT"))
                self.assertEqual(len(rows(Media(image))), 1 if name == "no signature" else 2)


def gpt_disk(parts: list[tuple[str, int, int, str]], *, sectors: int = 4096, sector: int = 512, grown: int = 0) -> bytes:
    """A GPT disk (UEFI 5.3) with valid checksums in both headers; ``grown`` sectors follow the backup header."""
    entries = b"".join(
        uuid.UUID(kind).bytes_le + uuid.UUID(int=7).bytes_le + struct.pack("<QQQ", first, last, 0)
        + name.encode("utf-16-le").ljust(72, b"\0")
        for kind, first, last, name in parts
    ).ljust(128 * 128, b"\0")
    table = len(entries) // sector

    def header(own: int, other: int, entries_at: int) -> bytes:
        fields = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, own, other, 2 + table, sectors - 2 - table,
                             uuid.UUID(int=9).bytes_le, entries_at, 128, 128, zlib.crc32(entries))
        return fields[:16] + struct.pack("<I", zlib.crc32(fields)) + fields[20:]

    return disk(sectors + grown, {
        0: boot_record(mbr_entry(0xEE, 1, sectors - 1)), 1: header(1, sectors - 1, 2), 2: entries,
        sectors - 1 - table: entries, sectors - 1: header(sectors - 1, 1, sectors - 1 - table),
    }, sector)


class VolumeImageTests(unittest.TestCase):
    """A boot sector also ends in 55 AA, so an image of one volume must not be read as a partition table."""

    @classmethod
    def setUpClass(cls) -> None:
        builder = VolumeBuilder()
        builder.add_file(builder.root, "a.txt", b"hello")
        volume = bytearray(builder.build_volume())
        # WHY: the message text of the Windows boot code covers the bytes of the MBR entries (0x1BE to 0x1FD).
        volume[0x1BE:0x1FE] = b"\r\nPress Ctrl+Alt+Del to restart\r\n".ljust(64, b"\0")
        cls.ntfs = bytes(volume)

    def test_volume_boot_sectors(self) -> None:
        fat32 = bytearray(self.ntfs)
        fat32[3:11], fat32[0x52:0x5A] = b"MSDOS5.0", b"FAT32   "
        fat16 = bytearray(self.ntfs)
        fat16[3:11], fat16[0x36:0x3E] = b"mkfs.fat", b"FAT16   "
        exfat = bytearray(self.ntfs)
        exfat[3:11] = b"EXFAT   "
        for name, image in (("NTFS", self.ntfs), ("FAT", bytes(fat32)), ("FAT", bytes(fat16)), ("exFAT", bytes(exfat))):
            with self.subTest(name):
                table, _sector = e01_native.native_partition_table(Media(image))
                self.assertEqual([(row["start_sector"], row["sector_count"], row["description"]) for row in table],
                                 [(0, len(image) // 512, f"{name} volume image")])
                self.assertTrue(table[0]["whole_media"])
                self.assertEqual(select_native_partition(table), 0)
                self.assertEqual(select_native_partition(table, preferred_start_sector=0), 0)

    @unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
    def test_files_of_an_ntfs_volume_image_are_recovered(self) -> None:
        with tempfile.TemporaryDirectory() as temp, patch.object(extraction, "open_ewf_segments", lambda _segments: Media(self.ntfs)):
            result = e01_native.extract_e01_native(Path("x.E01"), [Path("x.E01")], Path(temp) / "fs")
            self.assertEqual((Path(temp) / "fs" / "a.txt").read_bytes(), b"hello")
        self.assertEqual((result["selected_start_sector"], result["selected_partition"]["size_bytes"]), (0, len(self.ntfs)))


class GptTests(unittest.TestCase):
    PARTS: ClassVar[list[tuple[str, int, int, str]]] = [
        ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", 64, 255, "EFI"), (BASIC_DATA, 256, 3999, "Basic data partition"),
    ]
    ROWS: ClassVar[list[tuple[object, ...]]] = [(0, 64, 192, "EFI system partition"), (1, 256, 3744, "Basic data partition")]

    def test_a_raw_disk_keeps_its_partitions_when_the_first_or_second_sector_is_lost(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "disk.dd"
            for sector in (512, 4096):
                data = gpt_disk(self.PARTS, sector=sector)
                for lost in (0, 1):
                    with self.subTest(sector=sector, lost=lost):
                        image.write_bytes(data[:lost * sector] + bytes(sector) + data[(lost + 1) * sector:])
                        with e01_native.open_image_media(image) as (handle, _kind):
                            table, size = e01_native.native_partition_table(handle)
                        self.assertEqual(size, sector)
                        self.assertEqual([row["byte_offset"] for row in table], [64 * sector, 256 * sector])

    def test_unreadable_primary_sector_keeps_a_disc_and_a_verified_backup_readable(self) -> None:
        class Unreadable(Media):
            def read(self, size: int = -1) -> bytes:
                if self.tell() == 512:
                    raise OSError("unreadable sector")
                return super().read(size)

        disc = UdfDisc("Disc")
        disc.session({"memo.txt": b"test"})
        table, _ = e01_native.native_partition_table(Unreadable(disc.image()))
        self.assertEqual(table[0]["description"], "UDF volume image")
        disk = gpt_disk(self.PARTS)
        self.assertEqual(rows(Unreadable(disk)), self.ROWS)
        with self.assertRaisesRegex(OSError, "unreadable sector"):
            e01_native.native_partition_table(Unreadable(disk[:-512]))

    def test_empty_checksums_on_a_torn_header_do_not_hide_the_backup(self) -> None:
        data = bytearray(gpt_disk(self.PARTS))
        data[512 + 12:512 + 20] = bytes(8)
        struct.pack_into("<Q", data, 512 + 72, len(data) // 512)
        data[512 + 88:512 + 92] = bytes(4)
        self.assertEqual(rows(Media(data)), self.ROWS)

    def test_backup_header_serves_a_damaged_primary(self) -> None:
        """UEFI 5.3.2: a primary header with a wrong signature or checksum is replaced by the backup in the last sector."""
        for sector in (512, 4096):
            good = gpt_disk(self.PARTS, sector=sector)
            self.assertEqual(rows(Media(good, sector)), self.ROWS)
            for name, offset, size in (("wiped", sector, 34 * 512), ("header byte", sector + 73, 1), ("entry byte", 2 * sector + 33, 1)):
                with self.subTest(name, sector=sector):
                    damaged = good[:offset] + b"\x5a" * size + good[offset + size :]
                    self.assertEqual(rows(Media(damaged, sector)), self.ROWS)
                    table, _size = e01_native.native_partition_table(Media(damaged, sector))
                    self.assertEqual({row["partition_table_source"] for row in table}, {"gpt-backup"})

    def test_storage_spaces_and_lvm_types(self) -> None:
        """PARTITION_SPACES_GUID is a Storage Spaces member (Microsoft); Linux LVM has its own type GUID."""
        image = gpt_disk([("e75caf8f-f680-4cee-afa3-b001e56efc2d", 64, 2000, "pool"), (BASIC_DATA, 2001, 2100, "D"),
                          ("e6d6d379-f507-44c2-a23c-238f2a3df928", 2101, 2200, "vg0")])
        table, _sector = e01_native.native_partition_table(Media(image))
        self.assertEqual([row["description"] for row in table], ["Microsoft Storage Spaces", "Basic data partition", "Linux LVM"])
        self.assertEqual(select_native_partition(table[:2]), 2001)

    def test_backup_left_by_an_earlier_layout_is_not_used(self) -> None:
        old = gpt_disk(self.PARTS)
        image = boot_record(mbr_entry(0x07, 128, 512)) + bytes(33 * 512) + old[34 * 512 :]
        self.assertEqual(rows(Media(image)), [(0, 128, 512, "NTFS / exFAT")])


if __name__ == "__main__":
    unittest.main()
