"""Printable-string occurrences in raw hive bytes and their neighbourhoods."""

from __future__ import annotations

import bisect
from collections.abc import Iterable, Mapping, Sequence


def iter_registry_like_string_occurrences(blob: bytes) -> Iterable[dict[str, object]]:
    yield from iter_ascii_string_occurrences(blob)
    yield from iter_utf16le_string_occurrences(blob)


def iter_ascii_string_occurrences(blob: bytes, *, min_chars: int = 5) -> Iterable[dict[str, object]]:
    current = bytearray()
    start = 0
    for index, byte in enumerate(blob):
        if 32 <= byte <= 126:
            if not current:
                start = index
            current.append(byte)
            continue
        if len(current) >= min_chars:
            yield {"text": current.decode("ascii", errors="ignore"), "offset": start, "encoding": "ascii"}
        current.clear()
    if len(current) >= min_chars:
        yield {"text": current.decode("ascii", errors="ignore"), "offset": start, "encoding": "ascii"}


def iter_utf16le_string_occurrences(blob: bytes, *, min_chars: int = 4) -> Iterable[dict[str, object]]:
    current = bytearray()
    start = 0
    for index in range(0, len(blob) - 1, 2):
        value = int.from_bytes(blob[index : index + 2], "little", signed=False)
        if 32 <= value <= 126 or value in {9, 10, 13}:
            if not current:
                start = index
            current.extend(blob[index : index + 2])
            continue
        if len(current) >= min_chars * 2:
            text = current.decode("utf-16le", errors="ignore").strip()
            if text:
                yield {"text": text, "offset": start, "encoding": "utf-16le"}
        current.clear()
    if len(current) >= min_chars * 2:
        text = current.decode("utf-16le", errors="ignore").strip()
        if text:
            yield {"text": text, "offset": start, "encoding": "utf-16le"}


def occurrence_window_lookup(
    occurrences: Sequence[Mapping[str, object]],
    window_bytes: int,
):
    """Return ``nearby(offset)``: occurrences within ``window_bytes`` of ``offset``.

    Same rows, in the same (input) order, as filtering every occurrence with
    ``abs(offset - source) <= window_bytes``, but via binary search over the
    sorted offsets instead of a full scan per path occurrence (which made
    hive string clustering quadratic).
    """
    keyed = sorted((int(candidate.get("offset") or 0), index) for index, candidate in enumerate(occurrences))
    offsets = [offset for offset, _ in keyed]

    def nearby(source_offset: int) -> list[Mapping[str, object]]:
        low = bisect.bisect_left(offsets, source_offset - window_bytes)
        high = bisect.bisect_right(offsets, source_offset + window_bytes)
        return [occurrences[index] for index in sorted(keyed[position][1] for position in range(low, high))]

    return nearby
