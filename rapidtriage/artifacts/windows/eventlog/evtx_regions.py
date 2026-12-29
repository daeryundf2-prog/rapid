"""EVTX file, chunk and record headers and the record scan."""

from __future__ import annotations

import mmap
import zlib
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from ..._shared import find_bytes, read_u16, read_u32, read_u64
from .constants import (
    EVTX_CHUNK_HEADER_SIZE,
    EVTX_CHUNK_SIGNATURE,
    EVTX_CHUNK_SIZE,
    EVTX_FILE_HEADER_SIZE,
    EVTX_FILE_SIGNATURE,
    EVTX_RECORD_HEADER_SIZE,
    EVTX_RECORD_MAGIC,
    EVTX_RECORD_STATE_INACTIVE,
    EVTX_RECORD_STATE_LIVE,
    EVTX_RECORD_STATE_SLACK,
    EVTX_RECORD_STATE_UNKNOWN,
    MAX_NATIVE_EVTX_RECORD_SIZE,
)


class NativeEvtxRecordCandidate(NamedTuple):
    offset: int
    declared_size: int
    record_blob: bytes
    parseable: bool
    reason: str
    available_size: int


def iter_evtx_record_candidates(
    blob: bytes | mmap.mmap, *, start: int = 0, end: int | None = None
) -> Iterable[NativeEvtxRecordCandidate]:
    """Legacy magic scan of ``blob[start:end]`` (regions without a chunk header). No count cap."""
    offset = start
    scan_end = len(blob) if end is None else min(end, len(blob))
    while offset < scan_end:
        offset = find_bytes(blob, EVTX_RECORD_MAGIC, offset, scan_end)
        if offset < 0:
            return
        declared_size = read_u32(blob, offset + 4)
        # WHY: Record format: a record lies inside one 64 KiB chunk; the bytes behind that slot are another chunk's.
        slot_end = offset + EVTX_CHUNK_SIZE - (offset - EVTX_FILE_HEADER_SIZE) % EVTX_CHUNK_SIZE
        limit = min(scan_end, slot_end) if offset >= EVTX_FILE_HEADER_SIZE else scan_end
        available_size = limit - offset
        if declared_size < EVTX_RECORD_HEADER_SIZE:
            reason, preview_size = "declared-size-too-small", 4096
        elif declared_size > MAX_NATIVE_EVTX_RECORD_SIZE:
            reason, preview_size = "declared-size-too-large", 4096
        elif offset + declared_size > len(blob):
            reason, preview_size = "record-extends-past-eof", min(declared_size, 4096)
        elif offset + declared_size > limit and not _ends_as_a_record(blob, offset, declared_size):
            reason, preview_size = "record-extends-past-chunk", min(declared_size, 4096)
        else:
            yield NativeEvtxRecordCandidate(
                offset, declared_size, blob[offset : offset + declared_size], True, "record-size-plausible", max(available_size, declared_size)
            )
            offset += declared_size
            continue
        yield NativeEvtxRecordCandidate(
            offset, declared_size, blob[offset : min(limit, offset + preview_size)], False, reason, available_size
        )
        offset += len(EVTX_RECORD_MAGIC)


def _ends_as_a_record(blob: bytes | mmap.mmap, offset: int, size: int) -> bool:
    """Whether the evidence itself says that a record ends there: its size is repeated, or another record, a chunk or the
    empty end of its chunk follows."""
    # WHY: a log that lost or gained bytes has its chunks beside the 64 KiB slots, so an intact record can cross one.
    end = offset + size
    if read_u32(blob, end - 4) == size or blob[end : end + 4] == EVTX_RECORD_MAGIC or blob_startswith(blob, EVTX_CHUNK_SIGNATURE, end):
        return True
    behind = blob[end : end + EVTX_RECORD_HEADER_SIZE]
    inside = (find_bytes(blob, magic, offset + EVTX_RECORD_HEADER_SIZE, end) for magic in (EVTX_RECORD_MAGIC, EVTX_CHUNK_SIGNATURE))
    return bool(behind) and not any(behind) and all(at < 0 for at in inside)


@contextmanager
def open_evtx_binary_view(path: Path) -> Iterable[bytes | mmap.mmap]:
    with path.open("rb") as handle:
        if path.stat().st_size == 0:
            yield b""
            return
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            yield mapped


def blob_startswith(blob: bytes | mmap.mmap, prefix: bytes, offset: int = 0) -> bool:
    return blob[offset : offset + len(prefix)] == prefix


def native_evtx_file_header(blob: bytes | mmap.mmap) -> dict[str, object]:
    header_size = read_u32(blob, 32) or (min(EVTX_FILE_HEADER_SIZE, len(blob)))
    checksum = read_u32(blob, 124)
    return {
        "signature_valid": blob_startswith(blob, EVTX_FILE_SIGNATURE),
        "header_size": header_size,
        "file_size": len(blob),
        "oldest_chunk_number": read_u64(blob, 8),
        "current_chunk_number": read_u64(blob, 16),
        "next_record_identifier": read_u64(blob, 24),
        "minor_version": read_u16(blob, 36),
        "major_version": read_u16(blob, 38),
        "header_block_size": read_u16(blob, 40),
        # WHY: Record format (libevtx, "File header"): the chunk count has 4 bytes.
        "chunk_count": read_u32(blob, 42),
        "header_flags": read_u32(blob, 120),
        "header_checksum": checksum,
        "header_checksum_present": checksum != 0,
        "validation_status": "signature-only" if checksum == 0 else "checksum-present-unverified",
    }


def native_evtx_chunk_header(chunk_blob: bytes, chunk_offset: int) -> dict[str, object]:
    signature_valid = blob_startswith(chunk_blob, EVTX_CHUNK_SIGNATURE)
    header_size = read_u32(chunk_blob, 40) if signature_valid else 0
    last_record_offset = read_u32(chunk_blob, 44) if signature_valid else 0
    free_space_offset = read_u32(chunk_blob, 48) if signature_valid else 0
    legacy_free_space_offset = read_u32(chunk_blob, 44) if signature_valid else 0
    if not free_space_offset and legacy_free_space_offset >= EVTX_CHUNK_HEADER_SIZE:
        free_space_offset = legacy_free_space_offset
    return {
        "signature_valid": signature_valid,
        "chunk_offset": chunk_offset,
        "first_event_record_number": read_u64(chunk_blob, 8) if signature_valid else 0,
        "last_event_record_number": read_u64(chunk_blob, 16) if signature_valid else 0,
        "first_event_record_identifier": read_u64(chunk_blob, 24) if signature_valid else 0,
        "last_event_record_identifier": read_u64(chunk_blob, 32) if signature_valid else 0,
        "header_size": header_size,
        "last_record_offset": last_record_offset,
        "free_space_offset": free_space_offset,
        "events_checksum": read_u32(chunk_blob, 52) if signature_valid else 0,
        "header_checksum": read_u32(chunk_blob, 124) if signature_valid else 0,
        "flags": read_u32(chunk_blob, 120) if signature_valid else 0,
        # WHY: the EVTX chunk header CRC32 covers bytes 0-120 and 128-512, skipping the checksum field at offset 124 (libevtx format specification).
        "computed_header_crc32": evtx_crc32(chunk_blob[:120] + chunk_blob[128:EVTX_CHUNK_HEADER_SIZE])
        if len(chunk_blob) >= EVTX_CHUNK_HEADER_SIZE
        else 0,
        "computed_records_crc32": evtx_crc32(chunk_blob[EVTX_CHUNK_HEADER_SIZE:free_space_offset])
        if free_space_offset > EVTX_CHUNK_HEADER_SIZE and free_space_offset <= len(chunk_blob)
        else 0,
    }


def evtx_chunk_record_count(header: Mapping[str, object]) -> int:
    """How many records the header of a chunk states; 0 for an empty chunk and for identifiers no chunk can hold."""
    first, last = int(str(header["first_event_record_identifier"])), int(str(header["last_event_record_identifier"]))
    count = last - first + 1
    # WHY: format: an empty chunk has 2^64-1 as both identifiers, and a record takes at least its header and its trailing size.
    room = (EVTX_CHUNK_SIZE - EVTX_CHUNK_HEADER_SIZE) // (EVTX_RECORD_HEADER_SIZE + 4)
    return count if last < 2**64 - 1 and 0 < count <= room else 0


def native_evtx_chunk_integrity(chunk_blob: bytes, header: Mapping[str, object]) -> dict[str, object]:
    signature_valid = bool(header.get("signature_valid"))
    header_size = int(header.get("header_size") or 0)
    last_record_offset = int(header.get("last_record_offset") or 0)
    free_space_offset = int(header.get("free_space_offset") or 0)
    first_record_id = int(header.get("first_event_record_identifier") or 0)
    last_record_id = int(header.get("last_event_record_identifier") or 0)
    # WHY: Record format (libevtx, "Chunk header"): the field holds 128, the header without its string and template tables.
    header_size_plausible = header_size in {0, 128, EVTX_CHUNK_HEADER_SIZE}
    offsets_plausible = (
        free_space_offset == 0
        or EVTX_CHUNK_HEADER_SIZE <= free_space_offset <= len(chunk_blob) <= EVTX_CHUNK_SIZE
    )
    last_record_plausible = last_record_offset == 0 or EVTX_CHUNK_HEADER_SIZE <= last_record_offset <= max(free_space_offset, len(chunk_blob))
    record_range_plausible = not first_record_id or not last_record_id or first_record_id <= last_record_id
    expected_header_checksum = int(header.get("header_checksum") or 0)
    expected_events_checksum = int(header.get("events_checksum") or 0)
    computed_header = int(header.get("computed_header_crc32") or 0)
    computed_events = int(header.get("computed_records_crc32") or 0)
    return {
        "signature_valid": signature_valid,
        "header_size_plausible": header_size_plausible,
        "offsets_plausible": offsets_plausible,
        "last_record_offset_plausible": last_record_plausible,
        "record_identifier_range_plausible": record_range_plausible,
        "header_checksum_present": expected_header_checksum != 0,
        "events_checksum_present": expected_events_checksum != 0,
        "header_checksum_match": expected_header_checksum != 0 and expected_header_checksum == computed_header,
        "events_checksum_match": expected_events_checksum != 0 and expected_events_checksum == computed_events,
        "structure_plausible": signature_valid and header_size_plausible and offsets_plausible and last_record_plausible and record_range_plausible,
        "checksum_status": "matched" if (expected_header_checksum and expected_header_checksum == computed_header) else ("present-unmatched-or-algorithm-variant" if expected_header_checksum else "not-present"),
    }


def native_evtx_chunk_risk_flags(integrity: Mapping[str, object]) -> list[str]:
    flags: list[str] = []
    if not integrity.get("signature_valid"):
        flags.append("evtx-chunk-signature-invalid")
    if not integrity.get("offsets_plausible"):
        flags.append("evtx-chunk-offsets-invalid")
    if not integrity.get("record_identifier_range_plausible"):
        flags.append("evtx-chunk-record-range-invalid")
    if integrity.get("header_checksum_present") and not integrity.get("header_checksum_match"):
        flags.append("evtx-chunk-checksum-unmatched")
    return flags


def evtx_crc32(value: bytes) -> int:
    return zlib.crc32(value) & 0xFFFFFFFF


def native_evtx_chunk_context(blob: bytes, record_offset: int, record_size: int = 0) -> dict[str, object]:
    if record_offset < EVTX_FILE_HEADER_SIZE:
        chunk_offset = 0
    else:
        chunk_offset = EVTX_FILE_HEADER_SIZE + ((record_offset - EVTX_FILE_HEADER_SIZE) // EVTX_CHUNK_SIZE) * EVTX_CHUNK_SIZE
    signature = blob[chunk_offset : chunk_offset + len(EVTX_CHUNK_SIGNATURE)]
    signature_valid = signature == EVTX_CHUNK_SIGNATURE
    header = native_evtx_chunk_header(blob[chunk_offset : min(len(blob), chunk_offset + EVTX_CHUNK_SIZE)], chunk_offset)
    return native_evtx_chunk_context_from_header(header, record_offset, record_size, signature_valid=signature_valid)


def native_evtx_chunk_context_from_header(
    header: Mapping[str, object],
    record_offset: int,
    record_size: int = 0,
    *,
    signature_valid: bool | None = None,
) -> dict[str, object]:
    """Record-in-chunk boundary context from an already parsed chunk header (computed once per chunk)."""
    chunk_offset = int(header.get("chunk_offset") or 0)
    if signature_valid is None:
        signature_valid = bool(header.get("signature_valid"))
    relative_offset = record_offset - chunk_offset
    relative_end_offset = relative_offset + max(record_size, 0)
    free_space_offset = int(header.get("free_space_offset") or 0)
    last_record_offset = int(header.get("last_record_offset") or 0)
    record_within_chunk = 0 <= relative_offset < EVTX_CHUNK_SIZE and relative_end_offset <= EVTX_CHUNK_SIZE
    record_after_free_space = bool(signature_valid and free_space_offset and relative_offset >= free_space_offset)
    record_crosses_free_space = bool(
        signature_valid
        and free_space_offset
        and relative_offset < free_space_offset < relative_end_offset
    )
    record_after_last_record = bool(signature_valid and last_record_offset and relative_offset > last_record_offset)
    if not signature_valid:
        boundary_status = "no-valid-chunk-header"
    elif not record_within_chunk:
        boundary_status = "record-outside-chunk-bounds"
    elif record_after_free_space or record_after_last_record:
        boundary_status = "slack-or-deleted-region"
    elif record_crosses_free_space:
        boundary_status = "record-crosses-free-space-boundary"
    else:
        boundary_status = "allocated-record-region"
    return {
        "chunk_offset": chunk_offset,
        "chunk_signature_valid": signature_valid,
        "chunk_validation_status": "header-present" if signature_valid else "missing-or-not-a-chunk-header",
        "record_relative_offset": relative_offset,
        "record_relative_end_offset": relative_end_offset,
        "record_size": record_size,
        "record_within_chunk_bounds": record_within_chunk,
        "record_after_free_space": record_after_free_space,
        "record_crosses_free_space": record_crosses_free_space,
        "record_after_last_record": record_after_last_record,
        "chunk_boundary_status": boundary_status,
        "first_event_record_number": header.get("first_event_record_number", 0),
        "last_event_record_number": header.get("last_event_record_number", 0),
        "first_event_record_identifier": header.get("first_event_record_identifier", 0),
        "last_event_record_identifier": header.get("last_event_record_identifier", 0),
        "header_size": header.get("header_size", 0),
        "last_record_offset": header.get("last_record_offset", 0),
        "free_space_offset": header.get("free_space_offset", 0),
        "events_checksum": header.get("events_checksum", 0),
        "header_checksum": header.get("header_checksum", 0),
        "computed_header_crc32": header.get("computed_header_crc32", 0),
        "computed_records_crc32": header.get("computed_records_crc32", 0),
    }


def native_evtx_sequence(record_id: int, previous_record_id: int | None) -> dict[str, object]:
    if not record_id:
        status = "missing-record-id"
    elif previous_record_id is None:
        status = "first-record"
    elif record_id == previous_record_id + 1:
        status = "contiguous"
    elif record_id > previous_record_id + 1:
        status = "gap"
    else:
        status = "non-monotonic"
    return {
        "status": status,
        "previous_record_id": previous_record_id or "",
        "gap": record_id - previous_record_id - 1 if previous_record_id is not None and record_id > previous_record_id + 1 else 0,
    }


class EvtxRecordSlot(NamedTuple):
    """One record position found while walking a chunk (chunk-relative offsets)."""

    relative_offset: int
    declared_size: int
    parseable: bool
    reason: str
    state: str


def native_evtx_chunk_free_space_offset(chunk: bytes) -> int:
    free_space = read_u32(chunk, 48)
    if not free_space:
        legacy = read_u32(chunk, 44)
        if legacy >= EVTX_CHUNK_HEADER_SIZE:
            free_space = legacy
    return free_space


def _corroborated_size(chunk: bytes, start: int, declared: int, walk_end: int) -> int:
    """Shorten a damaged record only when its footer and the next record agree on the boundary."""
    minimum = EVTX_RECORD_HEADER_SIZE + 4
    # WHY: An overlapping signature can end past the declared byte range while starting inside it.
    stop = min(walk_end, start + declared + len(EVTX_RECORD_MAGIC) - 1)
    cursor = start + minimum
    while (hit := chunk.find(EVTX_RECORD_MAGIC, cursor, stop)) >= 0:
        if read_u32(chunk, hit - 4) == hit - start and hit + minimum <= walk_end:
            following = read_u32(chunk, hit + 4)
            if minimum <= following <= walk_end - hit and read_u32(chunk, hit + following - 4) == following:
                return hit - start
        cursor = hit + len(EVTX_RECORD_MAGIC)
    return declared


def iter_evtx_chunk_record_slots(chunk: bytes, *, active: bool | None) -> Iterable[EvtxRecordSlot]:
    """Live records (header walk up to the free-space offset), then the records behind the first break of that walk.

    Behind the break a record is still live when it lies before the free-space offset and continues the record
    identifiers that the chunk header declares; every other one is a slack hit.

    ``active`` is False for chunks past the file header's chunk count; their
    records are labelled ``inactive-chunk``. None means the file signature is invalid.
    """
    limit = min(len(chunk), EVTX_CHUNK_SIZE)
    free_space = native_evtx_chunk_free_space_offset(chunk)
    walk_end = min(free_space, limit) if free_space >= EVTX_CHUNK_HEADER_SIZE else EVTX_CHUNK_HEADER_SIZE
    state = EVTX_RECORD_STATE_LIVE if active else EVTX_RECORD_STATE_INACTIVE
    if active is None:
        state = EVTX_RECORD_STATE_UNKNOWN
    position = EVTX_CHUNK_HEADER_SIZE
    previous_id = max(0, read_u64(chunk, 24) - 1)
    while position + EVTX_RECORD_HEADER_SIZE <= walk_end:
        if chunk[position : position + 4] != EVTX_RECORD_MAGIC:
            break
        size = read_u32(chunk, position + 4)
        if size < EVTX_RECORD_HEADER_SIZE + 4 or position + size > limit:
            break
        if read_u32(chunk, position + size - 4) != size:
            size = _corroborated_size(chunk, position, size, walk_end)
        yield EvtxRecordSlot(position, size, True, "record-size-plausible", state)
        position += size
        previous_id = read_u64(chunk, position - size + 8)
    cursor = position
    last_id = read_u64(chunk, 32)
    while True:
        hit = chunk.find(EVTX_RECORD_MAGIC, cursor, limit)
        if hit < 0 or hit + 8 > limit:
            return
        size = read_u32(chunk, hit + 4)
        if size < EVTX_RECORD_HEADER_SIZE + 4:
            reason = "declared-size-too-small"
        elif hit + size > limit:
            reason = "record-extends-past-chunk"
        elif read_u32(chunk, hit + size - 4) != size:
            reason = "trailing-size-mismatch"
        else:
            record_id = read_u64(chunk, hit + 8)
            # WHY: format: the free-space offset ends the records of a chunk; damage to one of them (declared size 0) does
            # not make the later ones deleted.
            in_use = hit + size <= walk_end and previous_id < record_id <= last_id
            if in_use:
                previous_id = record_id
            yield EvtxRecordSlot(hit, size, True, "record-size-plausible", state if in_use else EVTX_RECORD_STATE_SLACK)
            cursor = hit + size
            continue
        yield EvtxRecordSlot(hit, size, False, reason, EVTX_RECORD_STATE_SLACK)
        cursor = hit + 4


def iter_native_evtx_regions(blob: bytes | mmap.mmap) -> Iterable[tuple[str, int, int]]:
    """``("chunk", index, offset)`` for each ElfChnk slot, ``("gap", start, end)`` otherwise."""
    offset = EVTX_FILE_HEADER_SIZE
    index = 0
    gap_start: int | None = None
    total = len(blob)
    while offset + len(EVTX_CHUNK_SIGNATURE) <= total:
        if blob[offset : offset + 8] == EVTX_CHUNK_SIGNATURE:
            if gap_start is not None:
                yield ("gap", gap_start, offset)
                gap_start = None
            yield ("chunk", index, offset)
        elif gap_start is None:
            gap_start = offset
        offset += EVTX_CHUNK_SIZE
        index += 1
    if gap_start is not None:
        yield ("gap", gap_start, total)


def native_evtx_live_record_ids(blob: bytes | mmap.mmap, declared_chunks: int) -> set[int]:
    """Pass 1: record ids of live records (active chunks only)."""
    live: set[int] = set()
    for kind, index, offset in iter_native_evtx_regions(blob):
        if kind != "chunk" or index >= declared_chunks:
            continue
        chunk = bytes(blob[offset : offset + EVTX_CHUNK_SIZE])
        for slot in iter_evtx_chunk_record_slots(chunk, active=True):
            if slot.state != EVTX_RECORD_STATE_LIVE:
                continue
            live.add(read_u64(chunk, slot.relative_offset + 8))
    return live
