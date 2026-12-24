"""Which files of an NTFS volume have data on given parts of the image.

The parts are chunks the container could not give back and sectors the acquisition could not read; a
copy of such a file holds zeros there. Every MFT record is read, so files no engine extracted
(alternate streams, metadata files, directory indexes) are named as well."""

from __future__ import annotations

import os
import struct
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..ewf_chunks import (
    SectorRange,
    acquisition_error_rows,
    damaged_chunk_rows,
    overlap,
)
from ..extraction_failures.stage_files import DELETED_REUSED_NAME, _write_json
from ..ntfs_logfile import last_log_sequence_number
from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups
from .cluster_owners import CERTAIN, POSSIBLE, DeletedFile, Overlap, later_owners
from .media import NativeImageError
from .ntfs_streams import (
    LOGFILE_RECORD,
    ROOT_RECORD,
    UNKNOWN_PARENT,
    NtfsMetadataStreams,
    written_runs,
)
from .ntfs_volume_facts import record_attributes

_ATTRIBUTE_NAMES = {0x20: "$ATTRIBUTE_LIST", 0x80: "$DATA", 0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP"}
BITMAP_RECORD = 6
_SEGMENT_MASK = 0xFFFF_FFFF_FFFF
_READ_RECORDS = 4096
_RESTART_PAGES_BYTES = 128 << 10
_MAX_LOG_BYTES = 256 << 20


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


def _clusters_in_use(bitmap: bytes, lcn: int, length: int) -> int:
    """Clusters of the run that the volume uses; a damaged run can state more clusters than the volume has."""
    length = min(length, len(bitmap) * 8 - lcn)
    if lcn < 0 or length <= 0:
        return 0
    bits = int.from_bytes(bitmap[lcn >> 3 : (lcn + length + 7) >> 3], "little") >> (lcn & 7)
    return (bits & ((1 << length) - 1)).bit_count()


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


def _base_record(volume: NtfsMetadataStreams, number: int, record: bytes) -> tuple[int, bytes]:
    """The base record of the deleted file that ``record`` belongs to; ``record`` itself when that is not known."""
    base = int.from_bytes(record[0x20:0x26], "little")
    if base:
        owner = apply_fixups(volume.read_mft(base * volume.record_size, volume.record_size))
        # WHY: deleting a file raises the sequence number of its base record by one; any other number is another file.
        if owner is not None and not owner[0x16] & 1 and (
            int.from_bytes(owner[0x10:0x12], "little") - int.from_bytes(record[0x26:0x28], "little") in (0, 1)
        ):
            return base, owner
    return number, record


def _deleted_files(volume: NtfsMetadataStreams, clusters: int) -> list[DeletedFile]:
    """Every deleted file of the ``$MFT`` that had written clusters below ``clusters``."""
    files: dict[int, DeletedFile] = {}
    for number, record in volume.iter_records(deleted=True):
        # WHY: a damaged run can lie outside the volume or state more clusters than it has.
        runs = [
            (lcn, min(count, clusters - lcn))
            for attribute in record_attributes(record)
            if not attribute.resident
            for lcn, count in written_runs(attribute, volume.cluster_size)
            if 0 <= lcn < clusters
        ]
        if not runs:
            continue
        key, owner = _base_record(volume, number, record)
        if key not in files:
            created, latest = _record_moments(owner) if key != number or not int.from_bytes(record[0x20:0x26], "little") else (0, 0)
            # WHY: format: bytes 8-15 are the $LogFile sequence number of the last change, for a deleted record its deletion.
            files[key] = DeletedFile(key, [], created, latest, int.from_bytes(owner[8:16], "little"))
        files[key].runs += runs
    if not _log_order_holds(volume):
        for file in files.values():
            file.deleted = 0
    return list(files.values())


def _log_order_holds(volume: NtfsMetadataStreams) -> bool:
    """Whether every record's ``$LogFile`` sequence number can have come from the log as it is now.

    WHY: some repair tools and drivers reset the log. Its numbers then start again below those the ``$MFT`` still has, and
    no longer tell which of two changes was the later one."""
    highest = max(
        (int.from_bytes(record[8:16], "little") for deleted in (False, True) for _number, record in volume.iter_records(deleted=deleted)),
        default=0,
    )
    try:
        stream = volume.open_stream(LOGFILE_RECORD)
        if stream is None:
            return False
        for tail, size in ((False, _RESTART_PAGES_BYTES), (True, _MAX_LOG_BYTES)):
            newest = last_log_sequence_number(volume.cluster_bytes(stream, size), tail=tail)
            if newest is None:
                return False
            if highest <= newest:
                return True
    except (NativeImageError, NtfsUnallocError, OSError):
        pass
    return False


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
        return write_reused_list(stage, [], [])
    copies: list[tuple[str, int, list[tuple[int, int]], bool]] = []
    for name in names:
        try:
            number = int(name.partition("-")[0])
            runs, stored_start = volume.content_clusters(number)
        except (ValueError, OSError, NativeImageError, NtfsUnallocError):
            continue
        if runs:
            copies.append((name, number, runs, stored_start))
    others = later_owners(_deleted_files(volume, len(bitmap) * 8), {copy[1] for copy in copies}) if copies else {}
    taken: list[dict[str, object]] = []
    possible: list[dict[str, object]] = []
    for name, number, runs, stored_start in copies:
        overlap = others.get(number) or Overlap()
        counts = {CERTAIN: 0, POSSIBLE: 0}
        start_state = 0
        for index, run in enumerate(runs):
            for lcn, length, (state, _) in overlap.states.pieces(max(run[0], 0), run[1]):
                used = length if state == CERTAIN else _clusters_in_use(bitmap, lcn, length)
                counts[CERTAIN] += used
                counts[POSSIBLE] += length - used if state == POSSIBLE else 0
                if stored_start and not index and lcn == run[0]:
                    start_state = CERTAIN if state == CERTAIN or _clusters_in_use(bitmap, lcn, 1) else state
        row: dict[str, object] = {"name": name, "mft_segment": number, "clusters": sum(length for _lcn, length in runs)}
        if counts[CERTAIN]:
            later = {"later_deleted_segments": sorted(overlap.later)[:10]} if overlap.later else {}
            taken.append({**row, "reused_clusters": counts[CERTAIN], "start_reused": start_state == CERTAIN, **later})
        if counts[POSSIBLE]:
            possible.append({**row, "possibly_reused_clusters": counts[POSSIBLE], "start_reused": start_state == POSSIBLE})
    return write_reused_list(stage, taken, possible, limit=limit)


def write_reused_list(
    stage: Path, taken: list[dict[str, object]], possible: list[dict[str, object]], *, limit: int = 1000
) -> dict[str, object]:
    """Write ``deleted-reused.json`` in ``stage`` for the collectors; the result holds the first ``limit`` of each list.

    ``possible``: another deleted file had the same clusters, and it is not known which of the two wrote there last."""
    (stage / DELETED_REUSED_NAME).unlink(missing_ok=True)
    if not taken and not possible:
        return {}
    _write_json(stage / DELETED_REUSED_NAME, {"files": taken, "possible": possible})
    whole = sum(row["reused_clusters"] == row["clusters"] for row in taken)
    return {
        "count": len(taken), "wholly_reused": whole, "files": taken[:limit],
        "possible_count": len(possible), "possible_files": possible[:limit],
    }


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
