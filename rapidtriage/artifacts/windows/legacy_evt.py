"""Active EVENTLOGRECORDs in the pre-Vista circular log format."""

from __future__ import annotations

import datetime as dt
import mmap
import struct
from collections.abc import Iterator

from ...core.filetime import plausibility
from .._shared import find_bytes

HEADER_SIZE = 48
RECORD_HEADER_SIZE = 56
EOF_MAGIC = struct.pack("<5I", 40, 0x11111111, 0x22222222, 0x33333333, 0x44444444)
MAX_RECORD_SIZE = 1024 * 1024
MAX_DIRTY_SCAN = 64 * 1024 * 1024


class EvtFormatError(ValueError):
    """Reason the active record walk could not finish."""


def _ring_bytes(blob: mmap.mmap | bytes, offset: int, size: int) -> bytes:
    tail = blob[offset : offset + size]
    return tail + blob[HEADER_SIZE : HEADER_SIZE + size - len(tail)]


def _bounds(blob: mmap.mmap | bytes) -> tuple[int, int, int, int]:
    if len(blob) < HEADER_SIZE + 40 or len(blob) % 4 or (
        blob[:16] != struct.pack("<I4sII", HEADER_SIZE, b"LfLe", 1, 1)
        or struct.unpack_from("<I", blob, 44)[0] != HEADER_SIZE
    ):
        raise EvtFormatError("invalid-file-header")

    def eof_at(offset: int) -> tuple[int, int, int, int] | None:
        if not HEADER_SIZE <= offset < len(blob) or offset % 4:
            return None
        marker = _ring_bytes(blob, offset, 40)
        if not marker.startswith(EOF_MAGIC) or marker[-4:] != struct.pack("<I", 40):
            return None
        start, end, following, oldest = struct.unpack_from("<4I", marker, 20)
        if end != offset or not HEADER_SIZE <= start < len(blob) or start % 4:
            return None
        return start, end, following, oldest

    header_bounds = struct.unpack_from("<4I", blob, 16)
    dirty = struct.unpack_from("<I", blob, 36)[0] & 1
    if not dirty:
        footer = eof_at(header_bounds[1])
        # A fresh XP log uses zero as the header's oldest record number,
        # while its empty EOF uses one. Both offsets must agree on emptiness.
        if header_bounds == (HEADER_SIZE, HEADER_SIZE, 1, 0) and footer == (HEADER_SIZE, HEADER_SIZE, 1, 1):
            return footer
        if footer != header_bounds:
            raise EvtFormatError("header-eof-disagreement")
        return header_bounds

    # An unflushed header may still point to the original empty log. Accept
    # one self-locating EOF only. Multiple surviving markers are ambiguous.
    if len(blob) > MAX_DIRTY_SCAN:
        raise EvtFormatError("dirty-header-scan-limit")
    found = None
    offset = HEADER_SIZE
    while (offset := find_bytes(blob, EOF_MAGIC, offset)) >= 0:
        candidate = eof_at(offset)
        if candidate is not None:
            if found is not None:
                raise EvtFormatError("ambiguous-dirty-eof")
            found = candidate
        offset += len(EOF_MAGIC)
    # The signature itself may cross the ring boundary.
    for offset in range(max(HEADER_SIZE, len(blob) - 16), len(blob), 4):
        candidate = eof_at(offset)
        if candidate is not None:
            if found is not None:
                raise EvtFormatError("ambiguous-dirty-eof")
            found = candidate
    if found is None:
        raise EvtFormatError("missing-dirty-eof")
    return found


def _strings(record: bytes, offset: int, end: int, count: int) -> tuple[list[str], list[tuple[int, str]]]:
    """``count`` NUL-terminated UTF-16LE strings and ``(index, raw hex)`` of each that was not valid UTF-16.

    WHY: an unpaired surrogate in one string (file names and application data may hold one) is no framing
    error: the string is shown with U+FFFD, its stored bytes are kept, and the walk goes on.
    """
    if offset % 2:
        raise EvtFormatError("unaligned-string")
    result = []
    invalid: list[tuple[int, str]] = []
    for index in range(count):
        terminator = offset
        while terminator + 2 <= end and record[terminator : terminator + 2] != b"\0\0":
            terminator += 2
        if terminator + 2 > end:
            raise EvtFormatError("unterminated-string")
        raw = record[offset:terminator]
        try:
            result.append(raw.decode("utf-16-le"))
        except UnicodeDecodeError:
            result.append(raw.decode("utf-16-le", errors="replace"))
            invalid.append((index, raw.hex()))
        offset = terminator + 2
    return result, invalid


def _decode(record: bytes) -> dict[str, object]:
    number, created, written, event = struct.unpack_from("<4I", record, 8)
    event_type, count, category = struct.unpack_from("<3H", record, 24)
    strings, sid_len, sid, data_len, data = struct.unpack_from("<5I", record, 36)
    end = len(record) - 4
    # Offsets for omitted fields can contain arbitrary values.
    next_field = end
    if data_len:
        if data < RECORD_HEADER_SIZE or data + data_len > end:
            raise EvtFormatError("invalid-data-range")
        next_field = data
    insertions = []
    invalid_strings: dict[str, str] = {}
    if count:
        if count > 256:
            raise EvtFormatError("invalid-string-count")
        if not RECORD_HEADER_SIZE <= strings < next_field:
            raise EvtFormatError("invalid-strings-range")
        insertions, invalid = _strings(record, strings, next_field, count)
        invalid_strings.update((f"Insertion{index + 1}", raw) for index, raw in invalid)
        next_field = strings
    user_sid = ""
    if sid_len:
        if sid < RECORD_HEADER_SIZE or sid + sid_len > next_field:
            raise EvtFormatError("invalid-sid-range")
        if sid_len < 8 or record[sid] != 1:
            raise EvtFormatError("invalid-sid")
        sub_count = record[sid + 1]
        if sub_count > 15 or sid_len != 8 + 4 * sub_count:
            raise EvtFormatError("invalid-sid")
        authority = int.from_bytes(record[sid + 2 : sid + 8], "big")
        authority_text = str(authority) if authority < 2**32 else f"0x{authority:012x}"
        sub_authorities = struct.unpack_from(f"<{sub_count}I", record, sid + 8)
        user_sid = "-".join(("S-1", authority_text, *map(str, sub_authorities)))
        next_field = sid
    (source, computer), invalid = _strings(record, RECORD_HEADER_SIZE, next_field, 2)
    invalid_strings.update((("SourceName", "ComputerName")[index], raw) for index, raw in invalid)
    generated = dt.datetime.fromtimestamp(created, dt.timezone.utc)
    timestamp = generated.isoformat()
    time_status = plausibility(generated)
    return {
        "record_id": str(number),
        "event_id": str(event & 0xFFFF),
        "event_id_qualifiers": event >> 16,
        "evt_event_type": event_type,
        "evt_event_category": category,
        "event_created_at": timestamp,
        "timestamp": timestamp,
        "timestamp_status": {"before-min": "out-of-range-before-1980", "future": "out-of-range-future"}.get(
            time_status, time_status
        ),
        "evt_time_written": dt.datetime.fromtimestamp(written, dt.timezone.utc).isoformat(),
        "provider_name": source,
        "computer": computer,
        "user_sid": user_sid,
        "data": {f"Insertion{i}": s for i, s in enumerate(insertions, 1)},
        **(
            {"evt_string_status": "invalid-utf16-replaced", "evt_invalid_utf16_strings_hex": invalid_strings}
            if invalid_strings
            else {}
        ),
    }


def iter_evt_records(blob: mmap.mmap | bytes) -> Iterator[dict[str, object]]:
    start, end, following, expected = _bounds(blob)
    if start == end:
        # Both the documented empty EOF (oldest zero) and the fresh XP
        # variant (oldest one) sit directly after the file header.
        if start != HEADER_SIZE or following != 1 or expected not in (0, 1):
            raise EvtFormatError("invalid-empty-log")
        return
    offset = start
    span = len(blob) - HEADER_SIZE
    remaining = (end - offset) % span
    if remaining > span - 40:
        raise EvtFormatError("record-range-overlaps-eof")
    while remaining:
        tail = len(blob) - offset
        if tail < RECORD_HEADER_SIZE:
            if tail > remaining or blob[offset:] != struct.pack("<I", 0x27) * (tail // 4):
                raise EvtFormatError("invalid-wrap-padding")
            remaining -= tail
            offset = HEADER_SIZE
            continue
        if expected == following:
            raise EvtFormatError("record-count-disagreement")
        size, magic, number = struct.unpack_from("<I4sI", blob, offset)
        if magic != b"LfLe" or size % 4 or not RECORD_HEADER_SIZE + 4 <= size <= min(remaining, MAX_RECORD_SIZE):
            raise EvtFormatError("invalid-record-header")
        record = _ring_bytes(blob, offset, size)
        if struct.unpack_from("<I", record, size - 4)[0] != size or number != expected:
            raise EvtFormatError("invalid-record-trailer-or-number")
        yield {**_decode(record), "evt_record_offset": offset, "evt_record_size": size}
        offset = HEADER_SIZE + (offset - HEADER_SIZE + size) % span
        remaining -= size
        expected = (expected + 1) & 0xFFFFFFFF
    if expected != following:
        raise EvtFormatError("record-count-disagreement")
