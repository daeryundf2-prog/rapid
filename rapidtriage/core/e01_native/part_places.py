"""Whether the last part of a split RAW image is where it belongs, by what the image itself records.

RAW parts have no header. Sizes that no tool cuts, or a first part that nothing can be compared with, leave open whether
a part lost its end since. File systems record places that can be looked at: the second boot sector and the records of
an NTFS volume, and the folders and the known file types of a FAT or exFAT volume.
"""

from __future__ import annotations

import contextlib
import itertools
import struct
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

from .fat_extraction import open_fat_volume
from .fat_volume import ClusterMap, FatEntryError, FatFamilyVolume, FatNode
from .media import EwfSectorReader, NativeImageError, RawMediaHandle
from .ntfs_volume_facts import NtfsVolumeFacts
from .partitions import (
    identify_partition_filesystems,
    native_partition_table,
    stated_media_end,
    volume_bytes,
)

IN_PLACE, SHORT, UNKNOWN = "in-place", "short", "unknown"
_SECTOR = 512
_SEARCHED_BYTES = 64 << 20
_SEARCHED_MARKS = 4
_BLOCK = 1 << 20
_MAX_FOLDERS = 512
_MAX_LIKELY = 400
_FILE_STARTS = {
    "jpg": b"\xff\xd8\xff", "jpeg": b"\xff\xd8\xff", "png": b"\x89PNG\r\n", "gif": b"GIF8", "pdf": b"%PDF-", "zip": b"PK\x03\x04",
    "docx": b"PK\x03\x04", "xlsx": b"PK\x03\x04", "pptx": b"PK\x03\x04", "doc": b"\xd0\xcf\x11\xe0", "xls": b"\xd0\xcf\x11\xe0", "hwp": b"\xd0\xcf\x11\xe0",
}
# WHY: records 0 to 3 of an NTFS volume are also in $MFTMirr, so only a later one names a single place of the evidence.
_FIRST_SINGLE_RECORD = 4


class _Mark(NamedTuple):
    """Something the volume records at ``position`` of the image, and whether it is there.

    ``is_it`` knows the first sector of a thing that names itself or its place; without it another thing of the same kind looks the same."""

    position: int
    there: bool
    is_it: Callable[[bytes], bool] | None = None


def last_part_place(parts: Sequence[Path]) -> str:
    """Of all ``parts`` read as one image: ``in-place``, ``short`` when bytes are missing before the end, else ``unknown``."""
    with contextlib.closing(RawMediaHandle(*parts)) as handle:
        media = handle.get_media_size()
        first_joint, last_joint = parts[0].stat().st_size, media - parts[-1].stat().st_size
        absent: list[_Mark] = []
        hits = misses = 0
        rows, _sector_size = native_partition_table(handle)
        identify_partition_filesystems(handle, rows)
        for mark in itertools.chain.from_iterable(_marks(handle, row, last_joint) for row in rows):
            if mark.is_it is not None:
                if mark.there:
                    return IN_PLACE
                absent.append(mark)
            elif hits + misses < _MAX_LIKELY:
                hits, misses = hits + mark.there, misses + (not mark.there)
        if any(_is_before(handle, mark, first_joint) for mark in absent[:_SEARCHED_MARKS]):
            return SHORT
        stated, _source = stated_media_end(handle)
        if 0 < stated <= first_joint:
            # WHY: evidence: every partition lies in the first part, so no file is behind a joint.
            return IN_PLACE
        if stated > media:
            # WHY: evidence: the end can be missing although the last part is where it belongs.
            return IN_PLACE if _agree(hits, misses) else SHORT
        # WHY: evidence: behind the partitions of a disk there is often free space, as long as what a cut part lost; behind a volume there is none.
        whole_volume = bool(rows and rows[0].get("whole_media")) and stated == media
        return IN_PLACE if whole_volume or _agree(hits, misses) else UNKNOWN


def _agree(hits: int, misses: int) -> bool:
    # WHY: evidence: in a moved part a file can start by chance where another is recorded, and in a whole one a few files are named wrongly.
    return hits > 1 and hits >= 4 * misses


def _marks(handle: Any, row: Mapping[str, Any], start: int) -> Iterator[_Mark]:
    """What the volume of a partition records at or behind ``start`` of the image and before its end."""
    base, size, filesystem = int(row["byte_offset"]), int(row["size_bytes"]), str(row.get("filesystem_guess") or "")
    if base + size <= start or not (filesystem in ("ntfs", "exfat") or filesystem.startswith("fat")):
        return
    with contextlib.suppress(NativeImageError, FatEntryError, OSError):
        found = _ntfs_marks(handle, base, size) if filesystem == "ntfs" else _folder_marks(open_fat_volume(handle, base, size, filesystem), base, start)
        for mark in found:
            if start <= mark.position < handle.get_media_size():
                yield mark


def _ntfs_marks(handle: Any, base: int, size: int) -> Iterator[_Mark]:
    reader = EwfSectorReader(handle)
    reader.seek(base)
    boot = reader.read(_SECTOR)
    second = base + volume_bytes(boot)
    reader.seek(second)
    yield _Mark(second, reader.read(_SECTOR) == boot, boot.__eq__)
    volume = NtfsVolumeFacts(EwfSectorReader(handle, base=base, size=min(size, handle.get_media_size() - base)))
    for number, offset in volume.mft_places(_FIRST_SINGLE_RECORD):
        reader.seek(base + offset)

        def is_record(sector: bytes, number: int = number) -> bool:
            return sector[:4] == b"FILE" and struct.unpack_from("<I", sector, 0x2C)[0] == number

        yield _Mark(base + offset, is_record(reader.read(_SECTOR).ljust(_SECTOR, b"\0")), is_record)


def _folder_marks(volume: FatFamilyVolume, base: int, start: int) -> Iterator[_Mark]:
    claims = ClusterMap(volume.last_cluster)
    waiting: deque[FatNode | None] = deque([None])
    for _ in range(_MAX_FOLDERS):
        if not waiting:
            return
        with contextlib.suppress(FatEntryError):
            for node in volume.entries(waiting.popleft(), claims):
                if isinstance(node, FatEntryError) or node.deleted or not 2 <= node.first_cluster <= volume.last_cluster:
                    continue
                position = base + volume.cluster_offset(node.first_cluster)
                there = volume.starts_folder(node.first_cluster) if node.is_dir else _starts_as_named(volume, node)
                if node.is_dir and (there or position < start):
                    waiting.append(node)
                if there is not None:
                    yield _Mark(position, there, volume.folder_start(node.first_cluster) if node.is_dir else None)


def _starts_as_named(volume: FatFamilyVolume, node: FatNode) -> bool | None:
    """Whether a file starts as its extension says; ``None`` for an unknown extension."""
    magic = _FILE_STARTS.get(node.name.rpartition(".")[2].lower())
    return volume.read(volume.cluster_offset(node.first_cluster), len(magic)) == magic if magic and node.size else None


def _is_before(handle: Any, mark: _Mark, first_joint: int) -> bool:
    """Whether the thing lies earlier than recorded: bytes of a part before it are missing."""
    if mark.is_it is None:
        return False
    begin = max(first_joint, mark.position - _SEARCHED_BYTES)
    # WHY: bytes cut off a part need not be whole sectors, but a copy of evidence stops at one.
    begin += (mark.position - begin) % _SECTOR
    for offset in range(begin, mark.position, _BLOCK):
        handle.seek(offset)
        block = handle.read(min(_BLOCK, mark.position - offset))
        if any(mark.is_it(block[at : at + _SECTOR]) for at in range(0, len(block) - _SECTOR + 1, _SECTOR)):
            return True
    return False
