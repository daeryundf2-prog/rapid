"""Synthetic FAT12/16/32 and exFAT volumes, built field by field from the Microsoft specifications.

Shares no code with the reader under test. Tests change ``table``, ``heap`` or an entry's bytes before
``image()`` to damage a volume.
"""

from __future__ import annotations

import datetime as dt
import struct
from dataclasses import dataclass, field

SECTOR = 512
STAMP = dt.datetime(2024, 5, 1, 12, 34, 56)
FILE, DIRECTORY, LABEL, LONG = 0x20, 0x10, 0x08, 0x0F


def dos(moment: dt.datetime) -> tuple[int, int]:
    return (moment.year - 1980) << 9 | moment.month << 5 | moment.day, moment.hour << 11 | moment.minute << 5 | moment.second // 2


@dataclass
class Folder:
    clusters: list[int]
    entries: bytearray = field(default_factory=bytearray)


@dataclass
class Placed:
    """Where a file landed: its clusters and its (first) directory entry in ``folder.entries``."""

    folder: Folder
    clusters: list[int]
    entry: int

    def patch(self, offset: int, layout: str, *values: int) -> None:
        struct.pack_into(layout, self.folder.entries, self.entry + offset, *values)


class _Volume:
    end_mark: int

    def __init__(self, clusters: int, cluster_size: int) -> None:
        self.cluster_count = clusters
        self.cluster_size = cluster_size
        self.table = [0] * (clusters + 2)
        self.heap = bytearray(clusters * cluster_size)
        self.folders: list[Folder] = []
        self._next = 2

    def take(self, count: int) -> list[int]:
        taken = list(range(self._next, self._next + count))
        self._next += count
        return taken

    def link(self, clusters: list[int]) -> None:
        for cluster, following in zip(clusters, [*clusters[1:], self.end_mark]):
            self.table[cluster] = following

    def store(self, clusters: list[int], data: bytes) -> None:
        if len(data) > len(clusters) * self.cluster_size:
            raise ValueError("content does not fit its clusters")
        for index, cluster in enumerate(clusters):
            piece = data[index * self.cluster_size : (index + 1) * self.cluster_size]
            start = (cluster - 2) * self.cluster_size
            self.heap[start : start + len(piece)] = piece

    def place(self, data: bytes, clusters: list[int] | None) -> list[int]:
        if clusters is None:
            clusters = self.take(-(-len(data) // self.cluster_size))
        self.store(clusters, data)
        return clusters


def short_checksum(name: bytes) -> int:
    total = 0
    for byte in name:
        total = ((total >> 1) + ((total & 1) << 7) + byte) % 256
    return total


class FatBuilder(_Volume):
    def __init__(self, bits: int, clusters: int, *, per_cluster: int = 1, label: bytes = b"") -> None:
        super().__init__(clusters, per_cluster * SECTOR)
        self.bits = bits
        self.per_cluster = per_cluster
        self.end_mark = {12: 0xFFF, 16: 0xFFFF, 32: 0x0FFF_FFFF}[bits]
        self.reserved = 32 if bits == 32 else 1
        self.root_entries = 0 if bits == 32 else 512
        self.table_sectors = -(-(clusters + 2) * bits // 8 // SECTOR)
        self.table[0:2] = [self.end_mark & ~0xFF | 0xF8, self.end_mark]
        self.root = self._folder(self.take(8) if bits == 32 else [])
        if label:
            self.root.entries += label.ljust(11) + bytes((LABEL,)) + bytes(20)
        self._numbered = 0

    def _folder(self, clusters: list[int]) -> Folder:
        folder = Folder(clusters)
        self.link(clusters)
        self.folders.append(folder)
        return folder

    def _entry(
        self, folder: Folder, name: str | bytes, attributes: int, first: int, size: int, moment: dt.datetime, deleted: bool
    ) -> int:
        """Long entries (for a ``str`` name) and the short one; returns the offset of the short entry."""
        if isinstance(name, bytes):
            short = name
        else:
            self._numbered += 1
            extension = name.rpartition(".")[2][:3].upper() if "." in name else ""
            short = (f"FILE~{self._numbered:<3}".encode() + extension.encode("ascii", "replace").ljust(3))[:11]
            units = name.encode("utf-16-le")
            count = -(-len(units) // 26)
            units = (units + b"\0\0").ljust(26 * count, b"\xff")[: 26 * count]
            for number in range(count, 0, -1):
                part = units[26 * (number - 1) : 26 * number]
                order = number | (0x40 if number == count else 0)
                folder.entries += (
                    bytes((0xE5 if deleted else order,)) + part[:10] + bytes((LONG, 0, short_checksum(short)))
                    + part[10:22] + b"\0\0" + part[22:]
                )
        date, time = dos(moment)
        at = len(folder.entries)
        folder.entries += (b"\xe5" + short[1:] if deleted else short) + struct.pack(
            "<BBBHHHHHHHI", attributes, 0, 150, time, date, date, first >> 16, time, date, first & 0xFFFF, size
        )
        return at

    def add(
        self,
        folder: Folder,
        name: str | bytes,
        data: bytes = b"",
        *,
        clusters: list[int] | None = None,
        moment: dt.datetime = STAMP,
        deleted: bool = False,
    ) -> Placed:
        clusters = self.place(data, clusters)
        if not deleted:
            self.link(clusters)
        first = clusters[0] if clusters else 0
        return Placed(folder, clusters, self._entry(folder, name, FILE, first, len(data), moment, deleted))

    def mkdir(self, folder: Folder, name: str | bytes, *, deleted: bool = False, clusters: int = 4) -> Folder:
        made = self._folder(self.take(clusters))
        parent = 0 if folder is self.root else folder.clusters[0]
        for dots, first in ((b".", made.clusters[0]), (b"..", parent)):
            self._entry(made, dots.ljust(11), DIRECTORY, first, 0, STAMP, False)
        self._entry(folder, name, DIRECTORY, made.clusters[0], 0, STAMP, deleted)
        if deleted:
            for cluster in made.clusters:
                self.table[cluster] = 0
        return made

    def boot_sector(self, sectors: int) -> bytes:
        small = sectors if sectors < 0x10000 and self.bits != 32 else 0
        boot = bytearray(SECTOR)
        boot[:11] = b"\xeb\x58\x90MSWIN4.1"
        struct.pack_into(
            "<HBHBHHBHHHII", boot, 11, SECTOR, self.per_cluster, self.reserved, 2, self.root_entries, small, 0xF8,
            0 if self.bits == 32 else self.table_sectors, 63, 255, 0, 0 if small else sectors,
        )
        tail = struct.pack("<BBBI", 0x80, 0, 0x29, 0x1234ABCD) + b"NO NAME    " + f"FAT{self.bits}".encode().ljust(8)
        if self.bits == 32:
            struct.pack_into("<IHHIHH", boot, 36, self.table_sectors, 0, 0, self.root.clusters[0], 1, 6)
            boot[64 : 64 + len(tail)] = tail
        else:
            boot[36 : 36 + len(tail)] = tail
        boot[510:] = b"\x55\xaa"
        return bytes(boot)

    def image(self) -> bytes:
        for folder in self.folders:
            if folder.clusters:
                self.store(folder.clusters, bytes(folder.entries).ljust(len(folder.clusters) * self.cluster_size, b"\0"))
        if self.bits == 12:
            packed = sum(value << 12 * index for index, value in enumerate(self.table)).to_bytes(self.table_sectors * SECTOR, "little")
        else:
            packed = struct.pack(f"<{len(self.table)}{'H' if self.bits == 16 else 'I'}", *self.table)
            packed = packed.ljust(self.table_sectors * SECTOR, b"\0")
        fixed_root = bytes(self.root.entries).ljust(self.root_entries * 32, b"\0") if self.root_entries else b""
        rest = packed * 2 + fixed_root + self.heap
        sectors = self.reserved + len(rest) // SECTOR
        boot = self.boot_sector(sectors)
        reserved = bytearray(boot.ljust(self.reserved * SECTOR, b"\0"))
        if self.bits == 32:
            info = bytearray(SECTOR)
            struct.pack_into("<I", info, 0, 0x41615252)
            struct.pack_into("<IIII", info, 484, 0x61417272, 0xFFFFFFFF, 0xFFFFFFFF, 0)
            info[508:] = b"\0\0\x55\xaa"
            reserved[SECTOR : 2 * SECTOR] = info
            reserved[6 * SECTOR : 8 * SECTOR] = boot + info
        return bytes(reserved) + rest


def set_checksum(entries: bytes) -> int:
    total = 0
    for index, byte in enumerate(entries):
        if index not in (2, 3):
            total = ((total >> 1) + ((total & 1) << 15) + byte) % 0x10000
    return total


class ExfatBuilder(_Volume):
    end_mark = 0xFFFF_FFFF

    def __init__(self, clusters: int, *, per_cluster_shift: int = 3, label: str = "") -> None:
        super().__init__(clusters, SECTOR << per_cluster_shift)
        self.shift = per_cluster_shift
        self.table[0:2] = [0xFFFF_FFF8, 0xFFFF_FFFF]
        self.used: set[int] = set()
        self.table_sectors = -(-(clusters + 2) * 4 // SECTOR)
        self.bitmap_clusters = self.take(-(-clusters // 8 // self.cluster_size) or 1)
        upcase = b"".join(struct.pack("<H", ord(chr(code).upper())) for code in range(128)) + struct.pack("<HH", 0xFFFF, 0xFF80)
        self.upcase_clusters = self.take(-(-len(upcase) // self.cluster_size))
        self.store(self.upcase_clusters, upcase)
        self.root = self._folder(2)
        for system in (self.bitmap_clusters, self.upcase_clusters, self.root.clusters):
            self.link(system)
            self.used.update(system)
        checksum = 0
        for byte in upcase:
            checksum = ((checksum >> 1) + ((checksum & 1) << 31) + byte) % (1 << 32)
        name = label.encode("utf-16-le")
        self.root.entries += bytes((0x83, len(label))) + name.ljust(30, b"\0")
        self.root.entries += struct.pack("<BB18xIQ", 0x81, 0, self.bitmap_clusters[0], -(-clusters // 8))
        self.root.entries += struct.pack("<B3xI12xIQ", 0x82, checksum, self.upcase_clusters[0], len(upcase))

    def _folder(self, clusters: int) -> Folder:
        folder = Folder(self.take(clusters))
        self.folders.append(folder)
        return folder

    def _entry(
        self, folder: Folder, name: str, attributes: int, clusters: list[int], size: int, valid: int,
        *, contiguous: bool, moment: dt.datetime, offset_minutes: int | None, deleted: bool,
    ) -> int:
        date, time = dos(moment)
        stamp = date << 16 | time
        zone = 0 if offset_minutes is None else 0x80 | offset_minutes // 15 & 0x7F
        count = -(-len(name) // 15)
        entries = bytearray(struct.pack("<BBHHHIIIBBBBB7x", 0x85, 1 + count, 0, attributes, 0, stamp, stamp, stamp, 0, 50, zone, zone, zone))
        flags = 1 | (2 if contiguous and clusters else 0)
        hashed = 0
        for byte in name.upper().encode("utf-16-le"):
            hashed = ((hashed >> 1) + ((hashed & 1) << 15) + byte) % 0x10000
        entries += struct.pack("<BBBBHHQIIQ", 0xC0, flags, 0, len(name), hashed, 0, valid, 0, clusters[0] if clusters else 0, size)
        units = name.encode("utf-16-le").ljust(30 * count, b"\0")
        for index in range(count):
            entries += b"\xc1\0" + units[30 * index : 30 * (index + 1)]
        struct.pack_into("<H", entries, 2, set_checksum(entries))
        if deleted:
            for index in range(0, len(entries), 32):
                entries[index] &= 0x7F
        at = len(folder.entries)
        folder.entries += entries
        return at

    def add(
        self, folder: Folder, name: str, data: bytes = b"", *, clusters: list[int] | None = None, valid: int | None = None,
        moment: dt.datetime = STAMP, offset_minutes: int | None = 540, deleted: bool = False,
    ) -> Placed:
        clusters = self.place(data, clusters)
        contiguous = clusters == list(range(clusters[0], clusters[0] + len(clusters))) if clusters else False
        if not deleted:
            self.used.update(clusters)
        if not contiguous:
            self.link(clusters)
        at = self._entry(
            folder, name, FILE, clusters, len(data), len(data) if valid is None else valid,
            contiguous=contiguous, moment=moment, offset_minutes=offset_minutes, deleted=deleted,
        )
        return Placed(folder, clusters, at)

    def mkdir(self, folder: Folder, name: str, *, deleted: bool = False) -> Folder:
        made = self._folder(2)
        if not deleted:
            self.used.update(made.clusters)
        self._entry(
            folder, name, DIRECTORY, made.clusters, 2 * self.cluster_size, 2 * self.cluster_size,
            contiguous=True, moment=STAMP, offset_minutes=540, deleted=deleted,
        )
        return made

    def reseal(self, placed: Placed) -> None:
        """Recompute the checksum of a patched entry set."""
        entries = placed.folder.entries
        end = placed.entry + 32 * (1 + entries[placed.entry + 1])
        struct.pack_into("<H", entries, placed.entry + 2, set_checksum(entries[placed.entry : end]))

    def image(self) -> bytes:
        for folder in self.folders:
            self.store(folder.clusters, bytes(folder.entries).ljust(len(folder.clusters) * self.cluster_size, b"\0"))
        bitmap = bytearray(-(-self.cluster_count // 8))
        for cluster in self.used:
            bitmap[(cluster - 2) // 8] |= 1 << (cluster - 2) % 8
        self.store(self.bitmap_clusters, bytes(bitmap))
        table_at = 24
        heap_at = table_at + self.table_sectors
        boot = bytearray(SECTOR)
        boot[:11] = b"\xeb\x76\x90EXFAT   "
        struct.pack_into(
            "<QQIIIIIIHHBBBBB", boot, 64, 0, heap_at + len(self.heap) // SECTOR, table_at, self.table_sectors, heap_at,
            self.cluster_count, self.root.clusters[0], 0x5678CDEF, 0x0100, 0, 9, self.shift, 1, 0x80, 0xFF,
        )
        boot[510:] = b"\x55\xaa"
        region = bytes(boot) + (bytes(SECTOR - 4) + b"\0\0\x55\xaa") * 8 + bytes(2 * SECTOR)
        checksum = 0
        for index, byte in enumerate(region):
            if index not in (106, 107, 112):
                checksum = ((checksum >> 1) + ((checksum & 1) << 31) + byte) % (1 << 32)
        region += struct.pack("<I", checksum) * (SECTOR // 4)
        table = struct.pack(f"<{len(self.table)}I", *self.table).ljust(self.table_sectors * SECTOR, b"\0")
        return region * 2 + table + self.heap


def quick_format(volume: FatBuilder) -> None:
    """What a quick format does to ``volume``: an empty root and table, every other cluster as it was."""
    for folder in volume.folders[1:]:
        volume.store(folder.clusters, bytes(folder.entries))
    del volume.folders[1:]
    volume.root.entries.clear()
    volume.table[2:] = [0] * volume.cluster_count
    volume.link(volume.root.clusters)


def extended_mbr(primary: bytes, drives: list[bytes]) -> bytes:
    """A disk with one primary FAT16 partition and ``drives`` as logical drives, each behind its own table."""
    primary_sectors = len(primary) // SECTOR
    extended = 64 + primary_sectors
    body = bytearray()
    starts = []
    for drive in drives:
        starts.append(len(body) // SECTOR)
        body += bytes(64 * SECTOR) + drive
    for index, drive in enumerate(drives):
        table = starts[index] * SECTOR
        struct.pack_into("<B3xB3xII", body, table + 0x1BE, 0, 0x06, 64, len(drive) // SECTOR)
        if index + 1 < len(drives):
            struct.pack_into("<B3xB3xII", body, table + 0x1CE, 0, 0x05, starts[index + 1], 64 + len(drives[index + 1]) // SECTOR)
        body[table + 510 : table + 512] = b"\x55\xaa"
    head = bytearray(64 * SECTOR)
    struct.pack_into("<B3xB3xII", head, 0x1BE, 0, 0x06, 64, primary_sectors)
    struct.pack_into("<B3xB3xII", head, 0x1CE, 0, 0x0F, extended, len(body) // SECTOR)
    head[510:512] = b"\x55\xaa"
    return bytes(head) + primary + bytes(body)


def mbr(volumes: list[tuple[int, bytes]]) -> bytes:
    """A disk with an MBR and ``(partition type, volume)`` placed one after another from sector 64."""
    head = bytearray(64 * SECTOR)
    body = b""
    for index, (kind, volume) in enumerate(volumes):
        struct.pack_into("<B3xB3xII", head, 0x1BE + 16 * index, 0, kind, 64 + len(body) // SECTOR, len(volume) // SECTOR)
        body += volume
    head[510:512] = b"\x55\xaa"
    return bytes(head) + body
