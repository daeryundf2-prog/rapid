"""Printable-string occurrences in raw hive bytes and their neighbourhoods."""

from __future__ import annotations

import bisect
from collections.abc import Callable, Iterable, Mapping, Sequence

from ....core.text_runs import ascii_runs
from ..ese import iter_utf16le_runs
from .constants import MAX_HIVE_STRING_SCAN_BYTES, STRING_CANDIDATE_LIMIT
from .values import looks_like_executable_path, parse_timestamp_value


def iter_registry_like_string_occurrences(blob: bytes) -> Iterable[dict[str, object]]:
    yield from iter_ascii_string_occurrences(blob)
    yield from iter_utf16le_string_occurrences(blob)


def iter_ascii_string_occurrences(blob: bytes, *, min_chars: int = 5) -> Iterable[dict[str, object]]:
    for offset, text in ascii_runs(blob, min_chars=min_chars):
        yield {"text": text, "offset": offset, "encoding": "ascii"}


def iter_utf16le_string_occurrences(blob: bytes, *, min_chars: int = 4) -> Iterable[dict[str, object]]:
    for offset, text in iter_utf16le_runs(blob, min_chars=min_chars):
        if text:
            yield {"text": text, "offset": offset, "encoding": "utf-16le"}


def occurrence_window_lookup(
    occurrences: Sequence[Mapping[str, object]],
    window_bytes: int,
) -> Callable[[int], list[Mapping[str, object]]]:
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


def executable_path_occurrences(occurrences: Iterable[Mapping[str, object]]) -> list[Mapping[str, object]]:
    return [item for item in occurrences if looks_like_executable_path(str(item.get("text") or ""))]


def nearby_offsets(nearby: Iterable[Mapping[str, object]]) -> list[int]:
    return sorted({int(candidate.get("offset") or 0) for candidate in nearby})[:100]


def nearby_timestamps(nearby: Iterable[Mapping[str, object]], source_offset: int) -> list[str]:
    """Timestamps written in the neighbouring strings, nearest to ``source_offset`` first."""
    return [
        value
        for _, value in sorted(
            {
                (abs(int(candidate.get("offset") or 0) - source_offset), parsed)
                for candidate in nearby
                for parsed in [parse_timestamp_value(str(candidate.get("text") or ""))]
                if parsed
            }
        )
    ]


def cluster_texts(cluster: Mapping[str, object], field: str) -> list[str]:
    """The list under ``field`` of a candidate cluster as strings (empty when absent)."""
    values = cluster.get(field)
    return [str(value) for value in values] if isinstance(values, list) else []


def cluster_neighbourhood(cluster: Mapping[str, object], window_bytes: int) -> dict[str, object]:
    """Where the strings around a candidate lie in the hive; the count tells whether the offset list is cut."""
    return {
        "nearby_offsets": cluster_offsets(cluster),
        "nearby_string_count": int(cluster.get("nearby_string_count") or 0),
        "cluster_window_bytes": window_bytes,
    }


def hive_string_scan_limitations() -> list[str]:
    return [f"The string scan reads at most the first {MAX_HIVE_STRING_SCAN_BYTES // (1024 * 1024)} MiB of the hive."]


def cluster_offsets(cluster: Mapping[str, object]) -> list[int]:
    offsets = cluster.get("nearby_offsets")
    return [int(value) for value in offsets if str(value).isdigit()][:25] if isinstance(offsets, list) else []


def string_candidate_fields(total: int) -> dict[str, object]:
    """Fields that mark a row as a raw string pivot, never as decoded evidence."""
    return {
        "severity": "none",
        "label": "문자열 후보 — 증거 아님",
        "evidence_class": "string-candidate-not-evidence",
        "string_candidate_total": total,
        "string_candidate_limit": STRING_CANDIDATE_LIMIT,
        "string_candidate_truncated": total > STRING_CANDIDATE_LIMIT,
        "legal_limitations": hive_string_scan_limitations(),
        # WHY: evidence attribution: the scan covers the whole hive, so neither the key nor the entry of a string is known.
        "source_key": "",
        "source_key_status": "unknown-string-found-in-whole-hive-scan",
        "evidence_strength": "string-in-hive-not-evidence",
        "nearby_strings_note": "주변 문자열(SID·시각·해시)은 위치가 가까울 뿐이며 이 경로와 같은 항목의 값인지 알 수 없습니다.",
        "string_candidate_note": "구조 디코드 행이 없을 때만 내보내는 문자열 피벗입니다. 타임라인·실행 증거로 쓰지 않습니다.",
    }
