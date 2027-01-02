"""Read-only exFAT volumes.

Written from the published specification only: Microsoft, *exFAT file system specification*
(https://learn.microsoft.com/windows/win32/fileio/exfat-specification). The sections used are 3.1
(boot sector), 4.1 (FAT), 6.2-6.4 (directory entries, SetChecksum, NoFatChain), 7.1 (allocation
bitmap), 7.3 (volume label), 7.4 (file entry, timestamps, UTC offsets), 7.6 (stream extension, name hash)
and 7.7 (file name).
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from .fat_volume import (
    ATTR_DIRECTORY,
    BROKEN_CHAIN,
    ENTRY_BYTES,
    INVALID_ENTRY,
    OUT_OF_VOLUME,
    ClusterMap,
    ClusterTable,
    EntryTimes,
    FatEntryError,
    FatFamilyVolume,
    FatNode,
    FatTime,
    Run,
    decode_time,
)
from .media import NativeImageError

_IN_USE = 0x80
_SECONDARY = 0x40
_BITMAP = 0x81
_LABEL = 0x83
_FILE = 0x85
_STREAM = 0xC0
_NAME = 0xC1
_NAME_CHARACTERS = 15
_LABEL_CHARACTERS = 15
"""Characters a label entry has room for. The specification allows 11, but NIST Data Leakage medium 1 has 14."""
_SECONDARY_COUNT = range(2, 19)
_MAX_DIRECTORY_BYTES = 256 << 20  # WHY: section 7.6.7 of the specification
_BITMAP_PAGE_BYTES = 64 << 10


@dataclass(frozen=True, slots=True)
class ExfatGeometry:
    """Byte layout from the boot sector (section 3.1)."""

    clusters: int
    cluster_size: int
    table_offset: int
    heap_offset: int
    root_cluster: int
    serial: int
    second_active: bool


def parse_exfat_boot_sector(boot: bytes) -> ExfatGeometry | None:
    """Layout of an exFAT boot sector; None when a field is outside the range section 3.1 allows."""
    if len(boot) < 512 or boot[3:11] != b"EXFAT   " or boot[510:512] != b"\x55\xaa" or any(boot[11:64]):
        return None
    volume_sectors, table, table_sectors, heap, clusters, root, serial, revision, flags = struct.unpack_from("<QIIIIIIHH", boot, 72)
    sector_shift, cluster_shift, tables = boot[108:111]
    if not (9 <= sector_shift <= 12 and cluster_shift <= 25 - sector_shift and tables in (1, 2) and revision >> 8 == 1):
        return None
    second = bool(flags & 1) and tables == 2
    if (
        table < 24
        or table + table_sectors * tables > heap
        or not clusters
        or heap + (clusters << cluster_shift) > volume_sectors
        or (clusters + 2) * 4 > table_sectors << sector_shift
        or not 2 <= root <= clusters + 1
    ):
        return None
    return ExfatGeometry(
        clusters=clusters,
        cluster_size=1 << sector_shift + cluster_shift,
        table_offset=table + (table_sectors if second else 0) << sector_shift,
        heap_offset=heap << sector_shift,
        root_cluster=root,
        serial=serial,
        second_active=second,
    )


def entry_set_checksum(entries: bytes) -> int:
    """SetChecksum of a directory entry set (section 6.3.3, figure 2)."""
    total = 0
    for index, byte in enumerate(entries):
        if index not in (2, 3):
            total = ((total & 1) << 15 | total >> 1) + byte & 0xFFFF
    return total


def name_hash(name: str) -> int:
    """NameHash of the upper-case name (section 7.6.4); the upper case is Unicode's, not the volume's table."""
    total = 0
    upper = "".join(big if len(big := letter.upper()) == 1 else letter for letter in name)
    for byte in upper.encode("utf-16-le", "surrogatepass"):
        total = ((total & 1) << 15 | total >> 1) + byte & 0xFFFF
    return total


def _time(stamp: int, ten_ms: int, offset: int) -> FatTime | None:
    """Section 7.4.10: the offset counts quarter hours in seven signed bits; bit 7 says it is valid."""
    minutes = ((offset & 0x7F) - (0x80 if offset & 0x40 else 0)) * 15 if offset & 0x80 else None
    return decode_time(stamp >> 16, stamp & 0xFFFF, ten_ms, minutes)


def _entry_times(entry: bytes) -> EntryTimes:
    created, modified, accessed, created_ms, modified_ms, *offsets = struct.unpack_from("<IIIBBBBB", entry, 8)
    return _time(modified, modified_ms, offsets[1]), _time(accessed, 0, offsets[2]), _time(created, created_ms, offsets[0])


class ExfatVolume(FatFamilyVolume):
    """An exFAT volume at ``base`` of an opened image."""

    filesystem = "exFAT"
    max_directory_bytes = _MAX_DIRECTORY_BYTES

    def __init__(self, handle: Any, base: int, size: int) -> None:
        super().__init__(handle, base, size)
        try:
            geometry = parse_exfat_boot_sector(self.read(0, 512))
        except FatEntryError:
            geometry = None
        if geometry is None:
            raise NativeImageError("exFAT 부트 섹터를 읽지 못했거나 값이 규격을 벗어나 파일을 추출할 수 없습니다(손상된 볼륨)")
        self._geometry = geometry
        self.serial = geometry.serial
        self.volume_name = ""
        self._set_heap(geometry.heap_offset, geometry.cluster_size, geometry.clusters)
        self.table = ClusterTable(self, [geometry.table_offset], 32, 0xFFFF_FFF8)
        self._bitmap: FatNode | None = None
        self._bitmap_page = (-1, b"")

    @property
    def entries_offset(self) -> int:
        return self._geometry.heap_offset

    def entry_times(self, offset: int) -> EntryTimes:
        """Times of the file entry at ``offset`` (section 7.4), of a deleted one too."""
        entry = self.read(offset, ENTRY_BYTES)
        if entry[0] | _IN_USE != _FILE:
            raise FatEntryError(INVALID_ENTRY)
        return _entry_times(entry)

    def _marked_allocated(self, cluster: int) -> bool:
        """Section 7.1.5. The FAT cannot answer this: a contiguous file has no entries in it."""
        if self._bitmap is None:
            raise FatEntryError(BROKEN_CHAIN)
        byte, bit = divmod(cluster - 2, 8)
        page, index = divmod(byte, _BITMAP_PAGE_BYTES)
        if self._bitmap_page[0] != page:
            self._bitmap_page = (page, self._read_bitmap(page * _BITMAP_PAGE_BYTES))
        data = self._bitmap_page[1]
        if index >= len(data):
            raise FatEntryError(OUT_OF_VOLUME)
        return bool(data[index] >> bit & 1)

    def _read_bitmap(self, skip: int) -> bytes:
        assert self._bitmap is not None
        want = min(_BITMAP_PAGE_BYTES, self._bitmap.size - skip)
        out = bytearray()
        if want > 0:
            for start, count in self.runs(self._bitmap):
                length = count * self.cluster_size
                if skip < length:
                    out += self.read(self.cluster_offset(start) + skip, min(length - skip, want - len(out)))
                    if len(out) == want:
                        break
                skip = max(0, skip - length)
        return bytes(out)

    def recoverable_runs(self, node: FatNode) -> tuple[list[Run], int, str]:
        """A deleted file that was not contiguous is first followed through what its FAT entries still say."""
        if not node.contiguous and node.size:
            needed = self.clusters_for(node.size)
            seen = ClusterMap(self.last_cluster)
            try:
                runs = []
                for start, count in self.chain(node.first_cluster, needed):
                    if not seen.claim(start, count) or any(self.allocated(start + index) for index in range(count)):
                        break
                    runs.append((start, count))
                else:
                    return runs, needed, "leftover-fat-chain-assumed"
            except FatEntryError:
                pass
        return super().recoverable_runs(node)

    def entries(self, directory: FatNode | None, claims: ClusterMap) -> Iterator[FatNode | FatEntryError]:
        if directory is None:
            root = FatNode("", True, 0, self._geometry.root_cluster, 0, ATTR_DIRECTORY)
            return self._parse(self._directory_chunks(self._claimed(root, claims)), root=True)
        if not directory.size:
            return iter(())
        return self._parse(self._directory_chunks(self._claimed(directory, claims)))

    def deleted_entries(self, directory: FatNode) -> tuple[Iterator[FatNode | FatEntryError], bool]:
        if directory.size > _MAX_DIRECTORY_BYTES:
            raise FatEntryError(INVALID_ENTRY)
        if not directory.size:
            return iter(()), True
        runs, clusters, _method = self.recoverable_runs(directory)
        return self._parse(self._directory_chunks(runs), deleted=True), clusters == self.clusters_for(directory.size)

    def _foreign_directory(self, head: bytes, cluster: int) -> bool | None:
        """An exFAT directory does not name itself: its first entry set must be whole and pass its checksum."""
        if head[0] | _IN_USE != _FILE or head[1] not in _SECONDARY_COUNT:
            return None
        node = self._node(head[: (1 + head[1]) * ENTRY_BYTES], self.cluster_offset(cluster), deleted=True)
        return None if node is None or node.checksum_failed else False

    def orphan_entries(self, cluster: int) -> tuple[Iterator[FatNode | FatEntryError], bool]:
        offset = self.cluster_offset(cluster)
        data = self.read(offset, min(self.cluster_size, self.max_directory_bytes))
        return self._parse([(offset, data)], deleted=True), 0 in data[::ENTRY_BYTES]

    def _parse(
        self, chunks: Iterable[tuple[int, bytes | FatEntryError]], *, root: bool = False, deleted: bool = False
    ) -> Iterator[FatNode | FatEntryError]:
        """Entry sets in order. A deleted set is reported only when its checksum or name hash still holds."""
        pending = bytearray()
        pending_offset = expected = 0
        for base, data in chunks:
            if isinstance(data, FatEntryError):
                pending.clear()
                yield data
                continue
            for position in range(0, len(data) - ENTRY_BYTES + 1, ENTRY_BYTES):
                kind = data[position]
                if pending:
                    if kind & _SECONDARY and kind & _IN_USE == pending[0] & _IN_USE:
                        pending += data[position : position + ENTRY_BYTES]
                        if len(pending) == expected:
                            node = self._node(pending, pending_offset, deleted=deleted)
                            if node is not None:
                                yield node
                            elif pending[0] & _IN_USE and not deleted:
                                yield FatEntryError(INVALID_ENTRY)
                            pending.clear()
                        continue
                    if pending[0] & _IN_USE and not deleted:
                        yield FatEntryError(INVALID_ENTRY)
                    pending.clear()
                if not kind:
                    return
                if kind | _IN_USE == _FILE:
                    pending += data[position : position + ENTRY_BYTES]
                    pending_offset, expected = base + position, (1 + pending[1]) * ENTRY_BYTES
                    if pending[1] not in _SECONDARY_COUNT:
                        if kind & _IN_USE and not deleted:
                            yield FatEntryError(INVALID_ENTRY)
                        pending.clear()
                elif root and kind == _LABEL:
                    length = min(data[position + 1], _LABEL_CHARACTERS) * 2
                    self.volume_name = data[position + 2 : position + 2 + length].decode("utf-16-le", "replace")
                elif root and kind == _BITMAP and bool(data[position + 1] & 1) == self._geometry.second_active:
                    first, size = struct.unpack_from("<IQ", data, position + 20)
                    self._bitmap = FatNode("", False, size, first, base + position, 0)
        if pending and pending[0] & _IN_USE and not deleted:
            yield FatEntryError(INVALID_ENTRY)

    def _node(self, stored_entries: bytes | bytearray, offset: int, *, deleted: bool) -> FatNode | None:
        """The file of one entry set; None when the set is not valid (sections 6.3.3, 7.4, 7.6, 7.7).

        WHY: Windows can delete a set it changed after the last checksum (NIST Data Leakage medium 1), so an
        erased set whose checksum fails is still taken when its name matches the stored name hash."""
        entries = bytearray(stored_entries)
        erased = not entries[0] & _IN_USE
        if erased:
            for index in range(0, len(entries), ENTRY_BYTES):
                entries[index] |= _IN_USE
        stored, attributes = struct.unpack_from("<HH", entries, 2)
        name_length = entries[ENTRY_BYTES + 3]
        name_entries = -(-name_length // _NAME_CHARACTERS)
        kinds = entries[ENTRY_BYTES::ENTRY_BYTES]
        checksum_failed = entry_set_checksum(entries) != stored
        if (
            (checksum_failed and not erased)
            or kinds[0] != _STREAM
            or not name_entries
            or kinds[1 : 1 + name_entries] != bytes((_NAME,)) * name_entries
        ):
            return None
        units = b"".join(entries[index + 2 : index + 32] for index in range(64, 64 + 32 * name_entries, 32))
        name = units[: name_length * 2].decode("utf-16-le", "replace")
        valid_size, _reserved, first_cluster, size = struct.unpack_from("<QIIQ", entries, ENTRY_BYTES + 8)
        if valid_size > size or (checksum_failed and name_hash(name) != int.from_bytes(entries[36:38], "little")):
            return None
        modified, accessed, created = _entry_times(entries)
        return FatNode(
            name=name,
            is_dir=bool(attributes & ATTR_DIRECTORY),
            size=size,
            first_cluster=first_cluster,
            entry_offset=offset,
            attributes=attributes,
            created=created,
            modified=modified,
            accessed=accessed,
            deleted=deleted or erased,
            contiguous=bool(entries[ENTRY_BYTES + 1] & 0x02) and size > 0,
            valid_size=valid_size,
            checksum_failed=checksum_failed,
        )
