"""MBR, extended and GPT partition tables of the native image reader, built from the published layouts."""

from __future__ import annotations

import io
import struct
import unittest

from rapidtriage.core import e01_native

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


if __name__ == "__main__":
    unittest.main()
