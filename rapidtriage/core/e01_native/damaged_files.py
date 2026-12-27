"""Which files of an NTFS volume have data on given parts of the image.

The parts are chunks the container could not give back and sectors the acquisition could not read; a
copy of such a file holds zeros there. Every MFT record is read, so files no engine extracted
(alternate streams, metadata files, directory indexes) are named as well."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from ..ewf_chunks import (
    ChunkDamageLog,
    SectorRange,
    acquisition_error_rows,
    damaged_chunk_rows,
    overlap,
    sector_total,
)
from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups
from .media import NativeImageError, ewf_sector_size
from .ntfs_streams import ROOT_RECORD, UNKNOWN_PARENT, NtfsMetadataStreams
from .ntfs_volume_facts import record_attributes

_ATTRIBUTE_NAMES = {0x20: "$ATTRIBUTE_LIST", 0x80: "$DATA", 0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP"}
_SEGMENT_MASK = 0xFFFF_FFFF_FFFF
_READ_RECORDS = 4096
_MAX_ROWS = 1000
FOLDER = "directory"
"""``stream`` of the list of files that a folder of a FAT, exFAT or disc volume holds."""
TABLE = "allocation-table"
TABLE_COPY = "allocation-table-copy"
"""``stream`` of a file allocation table, and of one that was read from its other copy."""


def _path(volume: NtfsMetadataStreams, number: int) -> str | None:
    """Path from the volume root; None when a folder of it is not known (deleted, damaged)."""
    if number == ROOT_RECORD:
        return ""
    try:
        path = volume.path_of(volume.record(number))
    except NativeImageError:
        return None
    return None if path.startswith(UNKNOWN_PARENT) else path


def _stream_label(attribute: Any) -> str:
    name = attribute.name()
    label = _ATTRIBUTE_NAMES.get(attribute.type_code, f"0x{attribute.type_code:x}")
    return f"{label}:{name}" if name else label


def files_with_data_on(volume: NtfsMetadataStreams, ranges: Sequence[SectorRange], *, limit: int = _MAX_ROWS) -> tuple[list[dict[str, object]], int]:
    """``(first ``limit`` rows, number of streams)`` for the volume-relative byte ``ranges``.

    ``damaged_bytes`` counts the allocated bytes of the stream in the ranges, slack behind its end left out
    where the size is known."""
    if not ranges:
        return [], 0
    size, cluster = volume.record_size, volume.cluster_size
    found: dict[tuple[int, str], dict[str, Any]] = {}
    for first in range(0, volume.mft_record_count, _READ_RECORDS):
        block = volume.read_mft(first * size, _READ_RECORDS * size)
        for number in range(first, first + len(block) // size):
            raw = block[(number - first) * size : (number - first + 1) * size]
            record = apply_fixups(raw) if raw[:4] == b"FILE" else None
            if record is None:
                continue
            base = int.from_bytes(record[0x20:0x28], "little") & _SEGMENT_MASK
            for attribute in record_attributes(record):
                if attribute.resident:
                    continue
                try:
                    runs = attribute.runs()
                except NtfsUnallocError:
                    continue
                position = attribute.first_cluster() * cluster
                end = attribute.data_size() if position == 0 else None
                damaged = 0
                for lcn, count in runs:
                    length = count * cluster
                    used = length if end is None else min(length, max(end - position, 0))
                    if lcn is not None and used:
                        damaged += overlap(ranges, lcn * cluster, used)
                    position += length
                if damaged:
                    key = (base or number, _stream_label(attribute))
                    row = found.setdefault(key, {"damaged_bytes": 0})
                    row["damaged_bytes"] += damaged
    rows: list[dict[str, object]] = []
    for (number, stream), row in sorted(found.items())[:limit]:
        header = apply_fixups(volume.read_mft(number * size, size))
        rows.append(
            {
                "path": _path(volume, number),
                "mft_segment": number,
                "mft_sequence": int.from_bytes(header[0x10:0x12], "little") if header else None,
                "deleted": not header[0x16] & 1 if header else None,
                "stream": stream,
                "damaged_bytes": row["damaged_bytes"],
            }
        )
    return rows, len(found)


def _causes(log: ChunkDamageLog) -> tuple[tuple[str, Sequence[SectorRange]], ...]:
    return ("chunk-checksum", log.damaged_sectors()), ("acquisition-error", log.container.acquisition_errors)


def lost_cause(handle: Any, offset: int, length: int) -> str:
    """Why the media bytes that were just read there are zeros that the disk did not hold; ``""`` when they are its own."""
    log = getattr(handle, "damage", None)
    if log is None:
        return ""
    size = ewf_sector_size(handle)
    first, last = offset // size, (offset + length - 1) // size
    return next((cause for cause, sectors in _causes(log) if overlap(sectors, first, last - first + 1)), "")


class DamagedContent:
    """The files of a FAT, exFAT or disc volume whose content was read as zeros, and the folders whose list was, noted while they are read."""

    def __init__(self, handle: Any, *, byte_offset: int, sector_size: int) -> None:
        self._log = handle.damage
        self._base, self._sector_size = byte_offset, sector_size
        self.files: list[dict[str, object]] = []
        self.total = 0

    def note(self, path: str, ranges: Sequence[tuple[int, int]], *, deleted: bool, stream: str = "$DATA") -> None:
        """``ranges``: volume offset and length of each part of the file or folder ``path`` that was just read."""
        size = self._sector_size
        for cause, sectors in _causes(self._log):
            if not sectors:
                continue
            damaged = [(start * size - self._base, count * size) for start, count in sectors]
            if found := sum(overlap(damaged, offset, length) for offset, length in ranges):
                known = next((row for row in self.files if (row["cause"], row["path"], row["stream"]) == (cause, path, stream)), None) if stream == FOLDER else None
                if known is not None:
                    known["damaged_bytes"] = int(str(known["damaged_bytes"])) + found
                    continue
                self.total += 1
                if len(self.files) < _MAX_ROWS:
                    row = {"path": path, "mft_segment": None, "deleted": deleted, "stream": stream, "damaged_bytes": found}
                    self.files.append({"cause": cause, **row})


def container_damage_report(
    handle: Any, volume: NtfsMetadataStreams | None, *, byte_offset: int, sector_size: int, content: DamagedContent | None = None,
    byte_size: int = 0,
) -> dict[str, object]:
    """What the open EWF ``handle`` could not give back so far, and the files it belongs to: those of the NTFS ``volume``,
    or those noted in ``content`` (``affected_stream_count`` is None without either).

    ``byte_size``: of the partition that was read; 0 leaves the sectors outside it uncounted."""
    log = handle.damage
    report: dict[str, object] = {
        "chunk_check": "chunks-read",
        "sector_size_bytes": sector_size,
        **damaged_chunk_rows(log),
        **acquisition_error_rows(log.container),
    }
    if byte_size:
        first, count = byte_offset // sector_size, -(-byte_size // sector_size)
        report["sectors_outside_partition"] = {
            cause: sector_total(sectors) - overlap(sectors, first, count) for cause, sectors in _causes(log)
        }
    if volume is None:
        files, total = ([], None) if content is None else (content.files, content.total)
        return {**report, "affected_streams": files, "affected_stream_count": total}
    files = []
    total = 0
    for cause, sectors in _causes(log):
        ranges = [(start * sector_size - byte_offset, count * sector_size) for start, count in sectors]
        rows, found = files_with_data_on(volume, ranges)
        files += [{"cause": cause, **row} for row in rows]
        total += found
    return {**report, "affected_streams": files, "affected_stream_count": total}
