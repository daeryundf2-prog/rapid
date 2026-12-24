"""Which files of an NTFS volume have data on given parts of the image.

The parts are chunks the container could not give back and sectors the acquisition could not read; a
copy of such a file holds zeros there. Every MFT record is read, so files no engine extracted
(alternate streams, metadata files, directory indexes) are named as well."""

from __future__ import annotations

import os
import struct
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..ewf_chunks import (
    SectorRange,
    acquisition_error_rows,
    damaged_chunk_rows,
    overlap,
)
from ..extraction_failures.stage_files import DELETED_REUSED_NAME, _write_json
from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups
from .media import NativeImageError
from .ntfs_streams import ROOT_RECORD, UNKNOWN_PARENT, NtfsMetadataStreams
from .ntfs_volume_facts import record_attributes

_ATTRIBUTE_NAMES = {0x20: "$ATTRIBUTE_LIST", 0x80: "$DATA", 0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP"}
BITMAP_RECORD = 6
_SEGMENT_MASK = 0xFFFF_FFFF_FFFF
_READ_RECORDS = 4096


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


def _used_clusters(bitmap: bytes, lcn: int, length: int, later: Iterable[tuple[int, int]] = ()) -> int:
    """One bit for each cluster of the run that the volume uses or that lies in one of the ``later`` runs."""
    length = min(length, len(bitmap) * 8 - lcn)  # WHY: a damaged run can state more clusters than the volume has.
    if lcn < 0 or length <= 0:
        return 0
    bits = int.from_bytes(bitmap[lcn >> 3 : (lcn + length + 7) >> 3], "little") >> (lcn & 7) & ((1 << length) - 1)
    for start, count in later:
        first, end = max(start, lcn), min(start + count, lcn + length)
        if first < end:
            bits |= (1 << (end - first)) - 1 << (first - lcn)
    return bits


@dataclass(slots=True)
class _DeletedCopy:
    """A recovered deleted file, the clusters it was read from, and what other deleted files stored there after it."""

    name: str
    segment: int
    runs: list[tuple[int, int]]
    last_alive: int
    later: dict[int, set[tuple[int, int]]] = field(default_factory=dict)
    """Runs of later files, by the first cluster of the run of this file they reach into."""
    later_segments: set[int] = field(default_factory=set)


def _record_moments(record: bytes) -> tuple[int, int]:
    """``(created, latest)`` FILETIME of a record: when the file was made, and the last moment it is known to have existed.

    WHY: a copied-back creation time in ``$STANDARD_INFORMATION`` is earlier than the one in ``$FILE_NAME``."""
    created = latest = 0
    for attribute in record_attributes(record):
        if attribute.type_code not in (0x10, 0x30) or not attribute.resident:
            continue
        value = attribute.value()[8 if attribute.type_code == 0x30 else 0 :]
        if len(value) >= 32:
            times = struct.unpack_from("<4Q", value)
            created, latest = max(created, times[0]), max(latest, *times)
    return created, latest


_SPAN_BLOCK = 4096


def _creation_time(volume: NtfsMetadataStreams, record: bytes) -> int:
    """When the file that the deleted ``record`` belongs to was made; 0 when that is not known."""
    base = int.from_bytes(record[0x20:0x26], "little")
    if not base:
        return _record_moments(record)[0]
    owner = apply_fixups(volume.read_mft(base * volume.record_size, volume.record_size))
    if owner is None or owner[0x16] & 1:
        return 0
    # WHY: deleting a file raises the sequence number of its base record by one; any other number is another file.
    raised = int.from_bytes(owner[0x10:0x12], "little") - int.from_bytes(record[0x26:0x28], "little")
    return _record_moments(owner)[0] if raised in (0, 1) else 0


def _written_runs(volume: NtfsMetadataStreams, record: bytes) -> Iterator[tuple[int, int]]:
    """``(first cluster, count)`` of what the streams of ``record`` had written.

    WHY: clusters behind the valid data length were given to the file but still hold what was there before."""
    for attribute in record_attributes(record):
        if attribute.resident:
            continue
        try:
            runs = attribute.runs()
        except NtfsUnallocError:
            continue
        position = attribute.first_cluster()
        written = -(-attribute.valid_data_length() // volume.cluster_size) if position == 0 else None
        for lcn, count in runs:
            used = count if written is None else min(count, written - position)
            position += count
            if lcn is not None and used > 0:
                yield lcn, used


def _mark_later_deleted(volume: NtfsMetadataStreams, copies: Sequence[_DeletedCopy], clusters: int) -> None:
    """Note on each copy the clusters that a file made after it, and deleted since, had written.

    WHY: ``$Bitmap`` shows those clusters free again, yet they hold the bytes of the later file."""

    def blocks(lcn: int, count: int) -> range:
        # WHY: a damaged run can lie outside the volume or state more clusters than it has.
        return range(max(lcn, 0) // _SPAN_BLOCK, -(-min(lcn + count, clusters) // _SPAN_BLOCK))

    spans: dict[int, list[tuple[int, int, _DeletedCopy]]] = {}
    for copy in copies:
        for lcn, count in copy.runs:
            for block in blocks(lcn, count):
                spans.setdefault(block, []).append((lcn, lcn + count, copy))
    for number, record in volume.iter_records(deleted=True):
        segment = int.from_bytes(record[0x20:0x26], "little") or number
        created: int | None = None
        for lcn, count in _written_runs(volume, record):
            for block in blocks(lcn, count):
                for start, end, copy in spans.get(block, ()):
                    if start >= lcn + count or end <= lcn or copy.segment == segment:
                        continue
                    if created is None:
                        created = _creation_time(volume, record)
                    if created > copy.last_alive:
                        copy.later.setdefault(start, set()).add((lcn, count))
                        copy.later_segments.add(segment)


def reused_deleted_files(volume: NtfsMetadataStreams, deleted_dir: Path, stage: Path, *, limit: int = 1000) -> dict[str, object]:
    """Recovered deleted files whose clusters other files have taken since: files that exist now, by the ``$Bitmap``, or
    later files that were deleted in turn, by their own MFT records.

    WHY: the copy of such a file holds the bytes of whatever was written there later, a Prefetch file under the name of a
    deleted database for one. The sweep names a copy ``<MFT record>-<name>``."""
    try:
        stream = volume.open_stream(BITMAP_RECORD)
        bitmap = b"" if stream is None else volume.cluster_bytes(stream, stream.size)
        names = sorted(os.listdir(deleted_dir))
    except (OSError, NativeImageError, NtfsUnallocError):
        return write_reused_list(stage, [], 0, limit=limit)
    copies: list[_DeletedCopy] = []
    for name in names:
        try:
            number = int(name.partition("-")[0])
            runs = volume.data_clusters(number)
            record = apply_fixups(volume.read_mft(number * volume.record_size, volume.record_size))
        except (ValueError, OSError, NativeImageError, NtfsUnallocError):
            continue
        if runs and record is not None:
            copies.append(_DeletedCopy(name, number, runs, _record_moments(record)[1]))
    if copies:
        _mark_later_deleted(volume, copies, len(bitmap) * 8)
    files: list[dict[str, object]] = []
    whole = 0
    for copy in copies:
        clusters = sum(length for _lcn, length in copy.runs)
        reused = sum(_used_clusters(bitmap, lcn, length, copy.later.get(lcn, ())).bit_count() for lcn, length in copy.runs)
        if not reused:
            continue
        whole += reused == clusters
        files.append(
            {
                "name": copy.name, "mft_segment": copy.segment, "clusters": clusters, "reused_clusters": reused,
                "start_reused": _used_clusters(bitmap, copy.runs[0][0], 1, copy.later.get(copy.runs[0][0], ())) == 1,
                **({"later_deleted_segments": sorted(copy.later_segments)[:10]} if copy.later_segments else {}),
            }
        )
    return write_reused_list(stage, files, whole, limit=limit)


def write_reused_list(stage: Path, files: list[dict[str, object]], whole: int | None, *, limit: int = 1000) -> dict[str, object]:
    """Write ``deleted-reused.json`` in ``stage`` for the collectors; the result holds the first ``limit`` of ``files``."""
    (stage / DELETED_REUSED_NAME).unlink(missing_ok=True)
    if not files:
        return {}
    _write_json(stage / DELETED_REUSED_NAME, {"files": files})
    return {"count": len(files), "wholly_reused": whole, "files": files[:limit]}


def files_with_data_on(volume: NtfsMetadataStreams, ranges: Sequence[SectorRange], *, limit: int = 1000) -> tuple[list[dict[str, object]], int]:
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


def container_damage_report(handle: Any, volume: NtfsMetadataStreams | None, *, byte_offset: int, sector_size: int) -> dict[str, object]:
    """What the open EWF ``handle`` could not give back so far, and the files of ``volume`` it belongs to
    (not listed without an NTFS volume: ``affected_stream_count`` is then None)."""
    log = handle.damage
    report: dict[str, object] = {
        "chunk_check": "chunks-read",
        **damaged_chunk_rows(log),
        **acquisition_error_rows(log.container),
    }
    if volume is None:
        return {**report, "affected_streams": [], "affected_stream_count": None}
    causes = (("chunk-checksum", log.damaged_sectors()), ("acquisition-error", log.container.acquisition_errors))
    files: list[dict[str, object]] = []
    total = 0
    for cause, sectors in causes:
        ranges = [(start * sector_size - byte_offset, count * sector_size) for start, count in sectors]
        rows, found = files_with_data_on(volume, ranges)
        files += [{"cause": cause, **row} for row in rows]
        total += found
    return {**report, "affected_streams": files, "affected_stream_count": total}
