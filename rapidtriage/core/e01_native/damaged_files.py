"""Which files of an NTFS volume have data on given parts of the image.

The parts are chunks the container could not give back and sectors the acquisition could not read; a
copy of such a file holds zeros there. Every MFT record is read, so files no engine extracted
(alternate streams, metadata files, directory indexes) are named as well."""

from __future__ import annotations

import os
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


def _clusters_in_use(bitmap: bytes, lcn: int, length: int) -> int:
    """Clusters of the run that the volume uses; a damaged run can state more clusters than the volume has."""
    length = min(length, len(bitmap) * 8 - lcn)
    if lcn < 0 or length <= 0:
        return 0
    bits = int.from_bytes(bitmap[lcn >> 3 : (lcn + length + 7) >> 3], "little") >> (lcn & 7)
    return (bits & ((1 << length) - 1)).bit_count()


def reused_deleted_files(volume: NtfsMetadataStreams, deleted_dir: Path, stage: Path, *, limit: int = 1000) -> dict[str, object]:
    """Recovered deleted files whose clusters the volume has given to other files since, by the ``$Bitmap``.

    WHY: the copy of such a file holds the bytes of whatever was written there later, a Prefetch file under the name of a
    deleted database for one. The sweep names a copy ``<MFT record>-<name>``.
    The result holds the first ``limit`` files; ``deleted-reused.json`` in ``stage`` has all of them for the collectors."""
    (stage / DELETED_REUSED_NAME).unlink(missing_ok=True)
    files: list[dict[str, object]] = []
    whole = 0
    try:
        stream = volume.open_stream(BITMAP_RECORD)
        bitmap = b"" if stream is None else volume.cluster_bytes(stream, stream.size)
        names = sorted(os.listdir(deleted_dir))
    except (OSError, NativeImageError, NtfsUnallocError):
        return {}
    for name in names:
        number = name.partition("-")[0]
        try:
            stream = volume.open_stream(int(number))
        except (ValueError, OSError, NativeImageError, NtfsUnallocError):
            continue
        runs = [(lcn, length) for lcn, length in stream.runs if lcn is not None] if stream else []
        clusters = sum(length for _lcn, length in runs)
        reused = sum(_clusters_in_use(bitmap, lcn, length) for lcn, length in runs)
        if not reused:
            continue
        whole += reused == clusters
        files.append(
            {
                "name": name, "mft_segment": int(number), "clusters": clusters, "reused_clusters": reused,
                "start_reused": _clusters_in_use(bitmap, runs[0][0], 1) == 1,
            }
        )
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
