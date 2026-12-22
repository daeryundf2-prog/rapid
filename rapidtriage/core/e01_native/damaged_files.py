"""Which files of an NTFS volume have data on given parts of the image.

The parts are chunks the container could not give back and sectors the acquisition could not read; a
copy of such a file holds zeros there. Every MFT record is read, so files no engine extracted
(alternate streams, metadata files, directory indexes) are named as well."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from ..ewf_chunks import (
    SectorRange,
    acquisition_error_rows,
    damaged_chunk_rows,
    overlap,
)
from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups
from .ntfs_volume_facts import NtfsVolumeFacts, record_attributes

_ATTRIBUTE_NAMES = {0x20: "$ATTRIBUTE_LIST", 0x80: "$DATA", 0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP"}
_FILE_NAME = 0x30
_DOS_NAME = 2
_ROOT_RECORD = 5
_SEGMENT_MASK = 0xFFFF_FFFF_FFFF
_MAX_DEPTH = 64
_READ_RECORDS = 4096


class _Paths:
    def __init__(self, volume: NtfsVolumeFacts) -> None:
        self._volume = volume
        self._names: dict[int, tuple[str, int, int] | None] = {}

    def _name(self, number: int) -> tuple[str, int, int] | None:
        """``(name, parent record, parent sequence)`` of the record's long name."""
        if number not in self._names:
            size = self._volume.record_size
            record = apply_fixups(self._volume.read_mft(number * size, size))
            found = None
            for attribute in record_attributes(record) if record is not None else ():
                if attribute.type_code != _FILE_NAME or not attribute.resident:
                    continue
                value = attribute.value()
                if len(value) < 66 or len(value) < 66 + 2 * value[64]:
                    continue
                parent = int.from_bytes(value[:8], "little")
                name = value[66 : 66 + 2 * value[64]].decode("utf-16-le", "replace")
                found = (name, parent & _SEGMENT_MASK, parent >> 48)
                if value[65] != _DOS_NAME:
                    break
            self._names[number] = found
        return self._names[number]

    def path(self, number: int) -> str | None:
        """Path from the volume root; None when a folder of it is not known (deleted, damaged)."""
        parts: list[str] = []
        while number != _ROOT_RECORD:
            entry = self._name(number)
            if entry is None or len(parts) >= _MAX_DEPTH:
                return None
            parts.append(entry[0])
            number = entry[1]
        return "/".join(reversed(parts))


def _stream_label(attribute: Any) -> str:
    name = attribute.name()
    label = _ATTRIBUTE_NAMES.get(attribute.type_code, f"0x{attribute.type_code:x}")
    return f"{label}:{name}" if name else label


def files_with_data_on(volume: NtfsVolumeFacts, ranges: Sequence[SectorRange], *, limit: int = 1000) -> tuple[list[dict[str, object]], int]:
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
    paths = _Paths(volume)
    rows: list[dict[str, object]] = []
    for (number, stream), row in sorted(found.items())[:limit]:
        header = apply_fixups(volume.read_mft(number * size, size))
        rows.append(
            {
                "path": paths.path(number),
                "mft_segment": number,
                "mft_sequence": int.from_bytes(header[0x10:0x12], "little") if header else None,
                "deleted": not header[0x16] & 1 if header else None,
                "stream": stream,
                "damaged_bytes": row["damaged_bytes"],
            }
        )
    return rows, len(found)


def container_damage_report(handle: Any, volume: NtfsVolumeFacts, *, byte_offset: int, sector_size: int) -> dict[str, object]:
    """What the open EWF ``handle`` could not give back so far, and the files of ``volume`` it belongs to."""
    log = handle.damage
    report: dict[str, object] = {
        "chunk_check": "chunks-read",
        **damaged_chunk_rows(log),
        **acquisition_error_rows(log.container),
    }
    causes = (("chunk-checksum", log.damaged_sectors()), ("acquisition-error", log.container.acquisition_errors))
    files: list[dict[str, object]] = []
    total = 0
    for cause, sectors in causes:
        ranges = [(start * sector_size - byte_offset, count * sector_size) for start, count in sectors]
        rows, found = files_with_data_on(volume, ranges)
        files += [{"cause": cause, **row} for row in rows]
        total += found
    return {**report, "affected_streams": files, "affected_stream_count": total}
