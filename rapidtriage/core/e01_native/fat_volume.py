"""Read-only FAT12/FAT16/FAT32 volumes, and the cluster chains exFAT shares with them.

Written from the published specification only: *Microsoft Extensible Firmware Initiative FAT32 File
System Specification*, version 1.03 (fatgen103). The sections used are "Boot Sector and BPB", "FAT
Data Structure", "FAT Type Determination", "FAT Directory Structure", "FAT Long Directory Entries"
and "Validating The Contents of a Directory". ``exfat_volume`` holds the exFAT structures.

Nothing on the volume is trusted. A cluster number is checked before it is followed, a cluster read
once is never read again for another entry (``ClusterMap``), and what cannot be read as specified is
a :class:`FatEntryError` about that one entry.
"""

from __future__ import annotations

import datetime as dt
import struct
from array import array
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from .media import NativeImageError

CHAIN_LOOP = "fat_chain_loops"
CROSS_LINKED = "fat_cross_linked"
BROKEN_CHAIN = "fat_broken_chains"
OUT_OF_VOLUME = "fat_out_of_volume"
UNREADABLE = "fat_unreadable"
INVALID_ENTRY = "fat_invalid_entries"
SKIP_REASONS = (CHAIN_LOOP, CROSS_LINKED, BROKEN_CHAIN, OUT_OF_VOLUME, UNREADABLE, INVALID_ENTRY)
"""Why one entry was skipped; each value is also its counter in the extraction stats."""

ENTRY_BYTES = 32
ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
_ATTR_LONG_NAME = 0x0F
_ATTR_LONG_NAME_MASK = 0x3F
_ATTR_RESERVED = 0xC0
_FREE_ENTRY = 0xE5
_LAST_LONG_ENTRY = 0x40
_MAX_LONG_ENTRIES = 20  # WHY: the specification allows 255 characters, 13 per entry
_FAT32_ENTRY_MASK = 0x0FFF_FFFF
_BITLOCKER_TO_GO = (424, bytes.fromhex("3bd66749292ed84a8399f6a339e3d001"))
"""Where a BitLocker To Go volume's boot sector carries the BitLocker identifier GUID, and the GUID."""

COPY_BYTES = 4 << 20
_DIRECTORY_CHUNK_BYTES = 32 << 10
_MAX_FAT_DIRECTORY_BYTES = 65_536 * ENTRY_BYTES
_TABLE_PAGE_BYTES = 64 << 10
_TABLE_PAGES = 64

Run = tuple[int, int]
"""``(first cluster, cluster count)`` of consecutive clusters."""


class FatEntryError(Exception):
    """One file, directory or entry that cannot be read; ``reason`` is one of ``SKIP_REASONS``."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class FatTime:
    """A stored wall-clock time. ``utc_offset_minutes`` is None when the volume records no zone."""

    local: dt.datetime
    utc_offset_minutes: int | None = None
    date_only: bool = False

    def text(self) -> str:
        """ISO 8601, with an offset only when the volume records one."""
        return self.local.date().isoformat() if self.date_only else self._aware().isoformat()

    def _aware(self) -> dt.datetime:
        if self.utc_offset_minutes is None:
            return self.local
        return self.local.replace(tzinfo=dt.timezone(dt.timedelta(minutes=self.utc_offset_minutes)))

    def unix_ns(self) -> int:
        """Nanoseconds since 1970 UTC; without a recorded zone, the wall clock read in this PC's zone."""
        moment = self._aware()
        return int(moment.replace(microsecond=0).timestamp()) * 10**9 + moment.microsecond * 1000


def decode_time(date: int, time: int, ten_ms: int = 0, utc_offset_minutes: int | None = None) -> FatTime | None:
    """The time of a DOS date/time pair ("Date and Time Formats"); None when unset or not a valid date."""
    if not date:
        return None
    try:
        local = dt.datetime(
            1980 + (date >> 9), date >> 5 & 0x0F, date & 0x1F, time >> 11, time >> 5 & 0x3F, (time & 0x1F) * 2
        )
        return FatTime(local + dt.timedelta(milliseconds=10 * ten_ms if ten_ms < 200 else 0), utc_offset_minutes)
    except (ValueError, OverflowError):
        return None


@dataclass(slots=True)
class FatNode:
    """One file or directory as its directory entry describes it."""

    name: str
    is_dir: bool
    size: int
    first_cluster: int
    entry_offset: int
    attributes: int
    created: FatTime | None = None
    modified: FatTime | None = None
    accessed: FatTime | None = None
    deleted: bool = False
    contiguous: bool = False
    valid_size: int | None = None
    """exFAT ValidDataLength: bytes past it were never written and read as zeros."""
    first_cluster_doubtful: bool = False
    """Deleted FAT32 entry whose high cluster word is zero on a volume that needs it."""

    @property
    def segment(self) -> int:
        """Position of the entry on the volume, unique per entry (``_OutputNames`` keys and tags)."""
        return self.entry_offset // ENTRY_BYTES


class ClusterMap:
    """Which clusters have been read, one bit each."""

    def __init__(self, last_cluster: int) -> None:
        self._bits = bytearray((last_cluster >> 3) + 1)

    def claim(self, start: int, count: int) -> bool:
        """Mark ``count`` clusters from ``start``; False (nothing marked) when any already was."""
        bits, end = self._bits, start + count - 1
        first, last = start >> 3, end >> 3
        head, tail = 0xFF << (start & 7) & 0xFF, 0xFF >> (7 - (end & 7))
        if first == last:
            mask = head & tail
            if bits[first] & mask:
                return False
            bits[first] |= mask
            return True
        between = last - first - 1
        if bits[first] & head or bits[last] & tail or bits.count(0, first + 1, last) != between:
            return False
        bits[first] |= head
        bits[last] |= tail
        bits[first + 1 : last] = b"\xff" * between
        return True


class ClusterTable:
    """The FAT, read a page at a time from the first copy that can be read ("FAT Data Structure")."""

    def __init__(self, volume: FatFamilyVolume, copies: list[int], bits: int, end_mark: int) -> None:
        self._volume = volume
        self._copies = copies
        self._bits = bits
        self._mask = _FAT32_ENTRY_MASK if bits == 28 else 0xFFFF_FFFF
        self.end_mark = end_mark
        self._entries_per_page = _TABLE_PAGE_BYTES * 8 // (32 if bits == 28 else bits)
        self._pages: OrderedDict[int, array[int]] = OrderedDict()

    def _load(self, page: int) -> array[int]:
        bits = 32 if self._bits == 28 else self._bits
        first = page * self._entries_per_page
        count = min(self._entries_per_page, self._volume.last_cluster + 1 - first)
        error = FatEntryError(UNREADABLE)
        for copy in self._copies:
            try:
                data = self._volume.read(copy + first * bits // 8, (count * bits + 7) // 8)
            except FatEntryError as exc:
                error = exc
                continue
            if bits == 12:
                pairs = int.from_bytes(data, "little")
                return array("H", (pairs >> 12 * index & 0xFFF for index in range(count)))
            return array("H" if bits == 16 else "I", data)
        raise error

    def __getitem__(self, cluster: int) -> int:
        page, index = divmod(cluster, self._entries_per_page)
        entries = self._pages.get(page)
        if entries is None:
            entries = self._load(page)
            if len(self._pages) >= _TABLE_PAGES:
                self._pages.popitem(last=False)
            self._pages[page] = entries
        return entries[index] & self._mask


class FatFamilyVolume:
    """What FAT12/16/32 and exFAT have in common: a cluster heap and a table that chains its clusters."""

    filesystem: str
    volume_name: str
    serial: int
    table: ClusterTable
    max_directory_bytes: int
    bitlocker_to_go = False
    """The files are those of the unencrypted reader volume; the user's own are encrypted inside them."""

    def __init__(self, handle: Any, base: int, size: int) -> None:
        self._handle = handle
        self._base = base
        self._size = min(size, int(handle.get_media_size()) - base)
        self.cluster_size = 0
        self.last_cluster = 1
        self._heap_offset = 0

    def _set_heap(self, offset: int, cluster_size: int, clusters: int) -> None:
        present = max(0, self._size - offset) // cluster_size
        self._heap_offset, self.cluster_size = offset, cluster_size
        self.last_cluster = min(clusters, present) + 1

    def read(self, offset: int, length: int) -> bytes:
        """Exactly ``length`` bytes at ``offset`` of the volume."""
        if offset + length > self._size:
            raise FatEntryError(OUT_OF_VOLUME)
        try:
            self._handle.seek(self._base + offset)
            data = self._handle.read(length)
        except OSError as exc:
            raise FatEntryError(UNREADABLE) from exc
        if len(data) != length:
            raise FatEntryError(UNREADABLE)
        return data

    def cluster_offset(self, cluster: int) -> int:
        return self._heap_offset + (cluster - 2) * self.cluster_size

    def allocated(self, cluster: int) -> bool:
        """Whether an existing file, a system structure or the bad-cluster mark holds ``cluster``."""
        return self.table[cluster] != 0

    @property
    def heap_bytes(self) -> int:
        """Room for content: a larger stored size cannot be true."""
        return (self.last_cluster - 1) * self.cluster_size

    def clusters_for(self, size: int) -> int:
        return -(-size // self.cluster_size)

    def chain(self, first: int, needed: int | None) -> Iterator[Run]:
        """Runs of the chain from ``first``: ``needed`` clusters, or up to its end mark when None.

        The chain may loop; the caller marks what it reads in a ``ClusterMap``.
        """
        table, last = self.table, self.last_cluster
        if not 2 <= first <= last:
            raise FatEntryError(OUT_OF_VOLUME)
        start = cluster = first
        taken = 1
        broken = False
        while needed is None or taken < needed:
            following = table[cluster]
            if not 2 <= following <= last:
                broken = needed is not None or following < table.end_mark
                break
            if following != cluster + 1:
                yield start, cluster - start + 1
                start = following
            cluster = following
            taken += 1
        yield start, cluster - start + 1
        if broken:
            raise FatEntryError(BROKEN_CHAIN)

    def runs(self, node: FatNode) -> Iterator[Run]:
        """Where ``node``'s content lies; a FAT directory has no stored size and runs to its end mark."""
        if node.contiguous:
            needed = self.clusters_for(node.size)
            if not 2 <= node.first_cluster <= node.first_cluster + needed - 1 <= self.last_cluster:
                raise FatEntryError(OUT_OF_VOLUME)
            yield node.first_cluster, needed
            return
        yield from self.chain(node.first_cluster, self.clusters_for(node.size) if node.size else None)

    def _claimed(self, node: FatNode, claims: ClusterMap) -> Iterator[Run]:
        for start, count in self.runs(node):
            if not claims.claim(start, count):
                raise FatEntryError(CHAIN_LOOP if self._loops(node) else CROSS_LINKED)
            yield start, count

    def _loops(self, node: FatNode) -> bool:
        own = ClusterMap(self.last_cluster)
        try:
            return not all(own.claim(start, count) for start, count in self.runs(node))
        except FatEntryError:
            return False

    def read_file(self, node: FatNode, claims: ClusterMap) -> Iterator[bytes]:
        """The written content of ``node`` in pieces of at most ``COPY_BYTES``."""
        size = node.size if node.valid_size is None else node.valid_size
        if node.size:
            yield from self.read_runs(self._claimed(node, claims), size)

    def read_runs(self, runs: Iterable[Run], size: int) -> Iterator[bytes]:
        """``size`` bytes of ``runs``; every run is still visited (and so checked) past ``size``."""
        for start, count in runs:
            offset = self.cluster_offset(start)
            end = offset + min(size, count * self.cluster_size)
            size -= end - offset
            while offset < end:
                data = self.read(offset, min(COPY_BYTES, end - offset))
                offset += len(data)
                yield data

    def _directory_chunks(self, runs: Iterable[Run]) -> Iterator[tuple[int, bytes | FatEntryError]]:
        """``(volume offset, content)`` of a directory; an unreadable piece is given as its error."""
        step = min(self.cluster_size, _DIRECTORY_CHUNK_BYTES)
        left = self.max_directory_bytes
        for start, count in runs:
            offset = self.cluster_offset(start)
            for position in range(offset, offset + count * self.cluster_size, step):
                if left <= 0:
                    raise FatEntryError(INVALID_ENTRY)
                left -= step
                yield position, self._try_read(position, step)

    def _try_read(self, offset: int, length: int) -> bytes | FatEntryError:
        try:
            return self.read(offset, length)
        except FatEntryError as exc:
            return exc

    def recoverable_runs(self, node: FatNode) -> tuple[list[Run], int, str]:
        """``(runs, clusters, method)`` still free of the content a deleted ``node`` had.

        Deletion frees the chain, so the content is assumed to have been stored consecutively from the
        first cluster. The run stops at the first cluster another file holds now.
        """
        first, needed = node.first_cluster, self.clusters_for(node.size)
        if not 2 <= first <= self.last_cluster or needed > self.last_cluster - 1:
            raise FatEntryError(OUT_OF_VOLUME)
        limit = min(needed, self.last_cluster - first + 1)
        free = 0
        while free < limit and not self.allocated(first + free):
            free += 1
        method = "contiguous-recorded" if node.contiguous else "contiguous-assumed"
        return [(first, free)] if free else [], free, method

    def entries(self, directory: FatNode | None, claims: ClusterMap) -> Iterator[FatNode | FatEntryError]:
        """Entries of ``directory`` (None: the root), deleted ones included. An unusable entry is given as its error."""
        raise NotImplementedError

    def deleted_entries(self, directory: FatNode) -> tuple[Iterator[FatNode | FatEntryError], bool]:
        """Entries left in the freed clusters of a deleted ``directory``, every one of them deleted, and
        whether they are known to be all it had."""
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class FatGeometry:
    """Byte layout from the BPB ("Boot Sector and BPB", "FAT Type Determination")."""

    bits: int
    clusters: int
    cluster_size: int
    table_offsets: tuple[int, ...]
    root_offset: int
    root_bytes: int
    heap_offset: int
    root_cluster: int
    serial: int
    label: bytes

    @property
    def filesystem(self) -> str:
        return "FAT32" if self.bits == 28 else f"FAT{self.bits}"


def parse_fat_boot_sector(boot: bytes) -> FatGeometry | None:
    """Layout of a FAT12/16/32 boot sector; None when a field is outside what the specification allows.

    The cluster count separates FAT12 from FAT16. A volume with BPB_FATSz16 = 0 has the FAT32 layout and
    is read as FAT32 even below 65,525 clusters: formatting tools write such volumes, and their table
    has 32-bit entries.
    """
    if len(boot) < 512 or boot[510:512] != b"\x55\xaa" or boot[0] not in (0xEB, 0xE9):
        return None
    sector, per_cluster, reserved, tables, root_entries, sectors16, media, table16 = struct.unpack_from("<HBHBHHBH", boot, 11)
    sectors = sectors16 or struct.unpack_from("<I", boot, 32)[0]
    if (
        sector not in (512, 1024, 2048, 4096)
        or not per_cluster
        or per_cluster & (per_cluster - 1)
        or not reserved
        or not tables
        or not (media == 0xF0 or media >= 0xF8)
    ):
        return None
    fat32 = not table16
    table_sectors, flags, version, root_cluster = (
        struct.unpack_from("<IHHI", boot, 36) if fat32 else (table16, 0, 0, 0)
    )
    root_sectors = -(-root_entries * ENTRY_BYTES // sector)
    root_start = reserved + tables * table_sectors
    clusters = (sectors - root_start - root_sectors) // per_cluster
    if not table_sectors or clusters < 1 or version or (not fat32 and (clusters >= 65_525 or not root_entries)):
        return None
    bits = 28 if fat32 else 12 if clusters < 4085 else 16
    clusters = min(clusters, table_sectors * sector * 8 // (32 if fat32 else bits) - 2)
    active = flags & 0x0F if flags & 0x80 else 0
    if active >= tables or clusters < 1:
        return None
    order = [active, *(number for number in range(min(tables, 16)) if number != active)]
    extended = 64 if fat32 else 36
    signed = boot[extended + 2] == 0x29
    return FatGeometry(
        bits=bits,
        clusters=clusters,
        cluster_size=per_cluster * sector,
        table_offsets=tuple((reserved + number * table_sectors) * sector for number in order),
        root_offset=root_start * sector,
        root_bytes=root_entries * ENTRY_BYTES,
        heap_offset=(root_start + root_sectors) * sector,
        root_cluster=root_cluster,
        serial=struct.unpack_from("<I", boot, extended + 3)[0] if signed else 0,
        label=boot[extended + 7 : extended + 18] if signed else b"",
    )


def short_name_checksum(name: bytes) -> int:
    """Checksum of an 11-byte short name that its long entries carry ("FAT Long Directory Entries")."""
    total = 0
    for byte in name:
        total = ((total & 1) << 7 | total >> 1) + byte & 0xFF
    return total


def _erased_first_byte(rest: bytes, checksum: int) -> int:
    """The first short-name byte that deletion overwrote: the only one that gives ``checksum``."""
    total = checksum
    for byte in reversed(rest):
        total = total - byte & 0xFF
        total = (total << 1 | total >> 7) & 0xFF
    return total


def _valid_short_name(name: bytes) -> bool:
    return name[0] != 0x20 and all(byte >= 0x20 or (index == 0 and byte == 0x05) for index, byte in enumerate(name))


def _decode_short_name(name: bytes) -> str:
    """``BASE.EXT``. The volume does not record the OEM code page; Korean Windows uses 949."""
    if name[0] == 0x05:
        name = b"\xe5" + name[1:]
    base, extension = (part.rstrip(b" ").decode("cp949", "replace") for part in (name[:8], name[8:]))
    return f"{base}.{extension}" if extension else base


def _long_name(parts: Iterable[bytes]) -> str:
    units = b"".join(part[1:11] + part[14:26] + part[28:32] for part in parts)
    for index in range(0, len(units), 2):
        if units[index : index + 2] == b"\x00\x00":
            units = units[:index]
            break
    return units.decode("utf-16-le", "replace")


class FatVolume(FatFamilyVolume):
    """A FAT12, FAT16 or FAT32 volume at ``base`` of an opened image."""

    max_directory_bytes = _MAX_FAT_DIRECTORY_BYTES

    def __init__(self, handle: Any, base: int, size: int) -> None:
        super().__init__(handle, base, size)
        try:
            boot = self.read(0, 512)
        except FatEntryError:
            boot = b""
        geometry = parse_fat_boot_sector(boot)
        if geometry is None:
            raise NativeImageError("FAT 부트 섹터를 읽지 못했거나 값이 규격을 벗어나 파일을 추출할 수 없습니다(손상된 볼륨)")
        self._geometry = geometry
        offset, identifier = _BITLOCKER_TO_GO
        self.bitlocker_to_go = boot[offset : offset + len(identifier)] == identifier
        self.filesystem = geometry.filesystem
        self.serial = geometry.serial
        label = geometry.label.rstrip(b" \x00")
        self.volume_name = "" if label == b"NO NAME" else label.decode("cp949", "replace")
        self._set_heap(geometry.heap_offset, geometry.cluster_size, geometry.clusters)
        end_mark = {12: 0xFF8, 16: 0xFFF8, 28: 0x0FFF_FFF8}[geometry.bits]
        self.table = ClusterTable(self, list(geometry.table_offsets), geometry.bits, end_mark)

    def entries(self, directory: FatNode | None, claims: ClusterMap) -> Iterator[FatNode | FatEntryError]:
        geometry = self._geometry
        if directory is not None:
            return self._parse(self._directory_chunks(self._claimed(directory, claims)))
        if geometry.bits != 28:
            step = _DIRECTORY_CHUNK_BYTES
            chunks = (
                (offset, self._try_read(offset, min(step, geometry.heap_offset - offset)))
                for offset in range(geometry.root_offset, geometry.root_offset + geometry.root_bytes, step)
            )
            return self._parse(chunks, root=True)
        root = FatNode("", True, 0, geometry.root_cluster, 0, ATTR_DIRECTORY)
        return self._parse(self._directory_chunks(self._claimed(root, claims)), root=True)

    def deleted_entries(self, directory: FatNode) -> tuple[Iterator[FatNode | FatEntryError], bool]:
        """Only the first cluster: a FAT directory entry stores no length, so nothing says where the rest
        was. The listing is complete when its end mark lies in that cluster."""
        first = directory.first_cluster
        if not 2 <= first <= self.last_cluster:
            raise FatEntryError(OUT_OF_VOLUME)
        offset = self.cluster_offset(first)
        data = b"" if self.allocated(first) else self.read(offset, self.cluster_size)
        if not data.startswith(b".          "):
            return iter(()), False
        return self._parse([(offset, data)], deleted=True), 0 in data[::ENTRY_BYTES]

    def _parse(
        self, chunks: Iterable[tuple[int, bytes | FatEntryError]], *, root: bool = False, deleted: bool = False
    ) -> Iterator[FatNode | FatEntryError]:
        long_entries: list[bytes] = []
        for base, data in chunks:
            if isinstance(data, FatEntryError):
                long_entries.clear()
                yield data
                continue
            for position in range(0, len(data) - ENTRY_BYTES + 1, ENTRY_BYTES):
                mark, attributes = data[position], data[position + 11]
                if not mark:
                    return
                entry = data[position : position + ENTRY_BYTES]
                if attributes & _ATTR_LONG_NAME_MASK == _ATTR_LONG_NAME:
                    if mark != _FREE_ENTRY and mark & _LAST_LONG_ENTRY:
                        long_entries.clear()
                    long_entries.append(entry)
                    del long_entries[:-_MAX_LONG_ENTRIES]
                    continue
                preceding = long_entries[::-1]
                long_entries.clear()
                if mark == _FREE_ENTRY:
                    if not attributes & (ATTR_VOLUME_ID | _ATTR_RESERVED):
                        yield self._node(entry, base + position, self._erased_name(entry, preceding), deleted=True)
                    continue
                if entry[:11] in (b".          ", b"..         "):
                    continue
                if attributes & _ATTR_RESERVED or not _valid_short_name(entry[:11]):
                    yield FatEntryError(INVALID_ENTRY)
                elif attributes & ATTR_VOLUME_ID:
                    if root:
                        self.volume_name = entry[:11].rstrip(b" ").decode("cp949", "replace")
                else:
                    name = self._stored_long_name(entry, preceding) or _decode_short_name(entry[:11])
                    yield self._node(entry, base + position, name, deleted=deleted)

    @staticmethod
    def _stored_long_name(entry: bytes, preceding: list[bytes]) -> str:
        """The long name when its entries are complete, in order and carry this short name's checksum."""
        checksum = short_name_checksum(entry[:11])
        for number, part in enumerate(preceding, start=1):
            if part[0] & ~_LAST_LONG_ENTRY != number or part[13] != checksum:
                return ""
            if part[0] & _LAST_LONG_ENTRY:
                return _long_name(preceding[:number])
        return ""

    @staticmethod
    def _erased_name(entry: bytes, preceding: list[bytes]) -> str:
        """Name of a deleted entry. Deletion erases the first short-name byte and the numbers of the long
        entries, so entries directly before this one with one shared checksum are taken as its long name.
        """
        parts = []
        for part in preceding:
            if part[0] != _FREE_ENTRY or part[13] != preceding[0][13]:
                break
            parts.append(part)
        if parts:
            first = _erased_first_byte(entry[1:11], parts[0][13])
            if _valid_short_name(bytes((first,)) + entry[1:11]) and not 0x61 <= first <= 0x7A:
                return _long_name(parts)
        rest = entry[2:11] if entry[1] >= 0x81 else entry[1:11]
        base, extension = rest[:-3], rest[-3:]
        text = "?" + base.rstrip(b" ").decode("cp949", "replace")
        suffix = extension.rstrip(b" ").decode("cp949", "replace")
        return f"{text}.{suffix}" if suffix else text

    def _node(self, entry: bytes, offset: int, name: str, *, deleted: bool) -> FatNode:
        ten_ms, created_time, created_date, accessed_date, high, time, date, low, size = struct.unpack_from(
            "<BHHHHHHHI", entry, 13
        )
        fat32 = self._geometry.bits == 28
        is_dir = bool(entry[11] & ATTR_DIRECTORY)
        accessed = decode_time(accessed_date, 0)
        return FatNode(
            name=name or "_",
            is_dir=is_dir,
            size=0 if is_dir else size,
            first_cluster=high << 16 | low if fat32 else low,
            entry_offset=offset,
            attributes=entry[11],
            created=decode_time(created_date, created_time, ten_ms),
            modified=decode_time(date, time),
            accessed=accessed and replace(accessed, date_only=True),
            deleted=deleted,
            first_cluster_doubtful=deleted and fat32 and not high and self.last_cluster > 0xFFFF,
        )
