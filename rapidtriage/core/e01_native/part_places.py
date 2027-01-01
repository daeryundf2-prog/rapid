"""Whether the last part of a split RAW image is where it belongs, by what the image itself records.

RAW parts have no header. Sizes that no tool cuts, or a first part that nothing can be compared with, leave open whether
a part lost its end since. File systems record places that can be looked at: the second boot sector and the records of
an NTFS volume, and the folders of a FAT volume.
"""

from __future__ import annotations

import contextlib
import itertools
import struct
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

from .fat_volume import ClusterMap, FatEntryError, FatNode, FatVolume
from .media import EwfSectorReader, NativeImageError, RawMediaHandle
from .ntfs_volume_facts import NtfsVolumeFacts
from .partitions import (
    identify_partition_filesystems,
    native_partition_table,
    stated_media_end,
    volume_bytes,
)

IN_PLACE, MOVED, SHORT, UNKNOWN = "in-place", "moved", "short", "unknown"
_SECTOR = 512
_SEARCHED_BYTES = 64 << 20
_SEARCHED_MARKS = 4
_BLOCK = 1 << 20
_MAX_FOLDERS = 512
# WHY: records 0 to 3 of an NTFS volume are also in $MFTMirr, so only a later one names a single place of the evidence.
_FIRST_SINGLE_RECORD = 4


class _Mark(NamedTuple):
    """Something that names itself or its place, which the volume records at ``position`` of the image; whether it is there.

    ``volume`` is where the volume starts."""

    volume: int
    position: int
    there: bool
    is_it: Callable[[bytes], bool]


def last_part_place(parts: Sequence[Path]) -> str:
    """Of all ``parts`` read as one image: ``in-place``; ``moved`` when it lies too early; ``short`` when bytes are missing
    before the end that the image states, in whichever part; else ``unknown``.

    WHY: evidence: only a thing that names itself or its place proves where the part is. Files of a known type do not: after a loss of
    whole clusters each can start where another one is recorded."""
    with contextlib.closing(RawMediaHandle(*parts)) as handle:
        media = handle.get_media_size()
        first_joint, last_joint = parts[0].stat().st_size, media - parts[-1].stat().st_size
        absent: list[_Mark] = []
        rows, _sector_size = native_partition_table(handle)
        identify_partition_filesystems(handle, rows)
        for mark in itertools.chain.from_iterable(_marks(handle, row, last_joint) for row in rows):
            if mark.there:
                return IN_PLACE
            absent.append(mark)
        if any(_is_before(handle, mark, first_joint) for mark in absent[:_SEARCHED_MARKS]):
            return MOVED
        stated, _source = stated_media_end(handle)
        if 0 < stated <= first_joint:
            # WHY: evidence: every partition lies in the first part, so no file is behind a joint.
            return IN_PLACE
        if stated > media:
            return SHORT
        # WHY: evidence: behind the partitions of a disk there is often free space, as long as what a cut part lost; behind a volume there is none.
        # Of an ext volume nothing was looked at that names its place, so the right size does not tell that the parts have the right order.
        whole = bool(rows) and rows[0].get("whole_media") and rows[0].get("filesystem_guess") != "ext"
        return IN_PLACE if whole and stated == media else UNKNOWN


def _marks(handle: Any, row: Mapping[str, Any], start: int) -> Iterator[_Mark]:
    """What the volume of a partition records at or behind ``start`` of the image and before its end."""
    base, size, filesystem = int(row["byte_offset"]), int(row["size_bytes"]), str(row.get("filesystem_guess") or "")
    if base + size <= start or not (filesystem == "ntfs" or filesystem.startswith("fat")):
        return
    with contextlib.suppress(NativeImageError, FatEntryError, OSError):
        found = _ntfs_marks(handle, base, size) if filesystem == "ntfs" else _folder_marks(FatVolume(handle, base, size), base, start)
        for mark in found:
            if mark.position >= start:
                yield mark


def _ntfs_marks(handle: Any, base: int, size: int) -> Iterator[_Mark]:
    reader = EwfSectorReader(handle)
    reader.seek(base)
    boot = reader.read(_SECTOR)
    second = base + volume_bytes(boot)
    reader.seek(second)
    yield _Mark(base, second, reader.read(_SECTOR) == boot, boot.__eq__)
    volume = NtfsVolumeFacts(EwfSectorReader(handle, base=base, size=min(size, handle.get_media_size() - base)))
    for number, offset in volume.mft_places(_FIRST_SINGLE_RECORD):
        reader.seek(base + offset)

        def is_record(sector: bytes, number: int = number) -> bool:
            return sector[:4] == b"FILE" and struct.unpack_from("<I", sector, 0x2C)[0] == number

        yield _Mark(base, base + offset, is_record(reader.read(_SECTOR).ljust(_SECTOR, b"\0")), is_record)


def _folder_marks(volume: FatVolume, base: int, start: int) -> Iterator[_Mark]:
    """The folders of a FAT volume: the first entry of each names the cluster it lies in. (An exFAT folder has no such entry.)"""
    claims = ClusterMap(volume.last_cluster)
    waiting: deque[FatNode | None] = deque([None])
    for _ in range(_MAX_FOLDERS):
        if not waiting:
            return
        with contextlib.suppress(FatEntryError):
            for node in volume.entries(waiting.popleft(), claims):
                if isinstance(node, FatEntryError) or not node.is_dir or node.deleted or not 2 <= node.first_cluster <= volume.last_cluster:
                    continue
                offset = volume.cluster_offset(node.first_cluster)
                is_folder = partial(volume.starts_folder, node.first_cluster)
                there = is_folder(volume.read(offset, _SECTOR))
                if there or base + offset < start:
                    waiting.append(node)
                yield _Mark(base, base + offset, there, is_folder)


def _is_before(handle: Any, mark: _Mark, first_joint: int) -> bool:
    """Whether the thing lies earlier than recorded: bytes of a part before it are missing."""
    # WHY: evidence: the first boot sector equals the second one, and another volume before it can hold records with the same numbers.
    begin = max(first_joint, mark.volume + _SECTOR, mark.position - _SEARCHED_BYTES)
    # WHY: bytes cut off a part need not be whole sectors, but a copy of evidence stops at one.
    begin += (mark.position - begin) % _SECTOR
    for offset in range(begin, min(mark.position, handle.get_media_size()), _BLOCK):
        handle.seek(offset)
        block = handle.read(min(_BLOCK, mark.position - offset))
        if any(mark.is_it(block[at : at + _SECTOR]) for at in range(0, len(block) - _SECTOR + 1, _SECTOR)):
            return True
    return False
