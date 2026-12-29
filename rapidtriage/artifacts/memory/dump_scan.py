"""Bounded scan of a memory dump for processes, URLs, addresses and keys."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from ...core.text_runs import UTF16_SURROGATE_HIGH_BYTES
from .constants import (
    BITLOCKER_RECOVERY_KEY_RE,
    BITLOCKER_RECOVERY_KEY_TEXT_RE,
    EMAIL_RE,
    EMAIL_TEXT_RE,
    ENVIRONMENT_TEXT_RE,
    IP_RE,
    IP_TEXT_RE,
    MEMORY_DUMP_CHUNK_SIZE,
    MEMORY_DUMP_KEY_PIVOT_RESERVE,
    MEMORY_DUMP_OVERLAP,
    MEMORY_DUMP_PIVOT_LIMIT,
    MEMORY_DUMP_PROCESS_CANDIDATE_LIMIT,
    MEMORY_DUMP_RANGE_COUNT,
    MEMORY_DUMP_SCAN_LIMIT,
    MEMORY_HIGH_SIGNAL_TERMS,
    MEMORY_SUSPICIOUS_TERMS,
    PROCESS_NAME_TEXT_RE,
    SUSPICIOUS_PROCESS_NAMES,
    URL_RE,
    URL_TAIL_LIMIT,
    URL_TAIL_RE,
    URL_TEXT_RE,
    URL_TEXT_TAIL_RE,
)
from .pivot_values import (
    add_environment_pivot,
    add_memory_pivot,
    byte_context_preview,
    collect_environment_pivots,
    command_line_indicators,
    decode_ansi_memory_text,
    first_non_environment_index,
    fold_case,
    ipv4_indicator_strength,
    is_environment_block_value,
    is_printf_template,
    printable_preview,
    text_context_preview,
    trim_indicator,
)
from .web_urls import classify_memory_url


def build_scan_ranges(file_size: int) -> list[tuple[int, int]]:
    if file_size <= 0:
        return []
    if file_size <= MEMORY_DUMP_SCAN_LIMIT:
        return [(0, file_size)]
    window_size = max(MEMORY_DUMP_CHUNK_SIZE, MEMORY_DUMP_SCAN_LIMIT // MEMORY_DUMP_RANGE_COUNT)
    anchors = (
        0,
        max(0, file_size // 3 - window_size // 2),
        max(0, (file_size * 2) // 3 - window_size // 2),
        max(0, file_size - window_size),
    )
    ranges: list[tuple[int, int]] = []
    for start in anchors:
        end = min(file_size, start + window_size)
        if not ranges or start > ranges[-1][1]:
            ranges.append((start, end))
            continue
        previous_start, previous_end = ranges[-1]
        ranges[-1] = (previous_start, max(previous_end, end))
    return ranges


def scanned_bytes(scan_ranges: list[tuple[int, int]]) -> int:
    return sum(max(0, end - start) for start, end in scan_ranges)


def scan_memory_dump(
    path: Path,
    scan_ranges: list[tuple[int, int]],
    coverage: dict[str, list[tuple[int, int]]] | None = None,
    read_errors: list[str] | None = None,
) -> list[dict[str, object]]:
    """Pivots whose first byte lies in one of ``scan_ranges``.

    Each chunk is searched together with ``MEMORY_DUMP_OVERLAP`` bytes on both sides, also outside the range, and
    reports only the values that start in it: a value on a seam is read whole, once, with the text around it.

    Once the pivot limit is reached only BitLocker recovery keys are searched for, in their reserved slots.
    ``coverage``, when given, receives the ranges actually searched: ``"indicators"`` for every pivot type and
    ``"bitlocker_keys"`` for the keys. A read error ends the scan; its text is added to ``read_errors``.
    """
    coverage = {} if coverage is None else coverage
    indicator_ranges = coverage.setdefault("indicators", [])
    key_ranges = coverage.setdefault("bitlocker_keys", [])
    key_limit = MEMORY_DUMP_PIVOT_LIMIT + MEMORY_DUMP_KEY_PIVOT_RESERVE
    pivots: list[dict[str, object]] = []
    seen: set[tuple[str, str, int]] = set()
    try:
        with path.open("rb") as handle:
            for range_start, end in scan_ranges:
                start = indicators_end = keys_end = range_start
                data = b""
                data_offset = max(0, start - MEMORY_DUMP_OVERLAP)
                handle.seek(data_offset)
                while start < end and len(pivots) < key_limit:
                    owned = (start, min(end, start + MEMORY_DUMP_CHUNK_SIZE))
                    data += handle.read(owned[1] + MEMORY_DUMP_OVERLAP - data_offset - len(data))
                    if data_offset + len(data) <= start:
                        break
                    if len(pivots) < MEMORY_DUMP_PIVOT_LIMIT:
                        collect_memory_pivots(data, data_offset, pivots, seen, owned)
                        collect_memory_process_candidates(data, data_offset, pivots, seen, owned)
                        # WHY: evidence coverage: a chunk in which the limit was reached was not searched for every
                        # type, so the indicator range ends before it.
                        if len(pivots) < MEMORY_DUMP_PIVOT_LIMIT:
                            indicators_end = owned[1]
                    else:
                        collect_bitlocker_key_pivots(data, data_offset, pivots, seen, owned)
                    if len(pivots) < key_limit:
                        keys_end = owned[1]
                    start = owned[1]
                    next_offset = max(data_offset, start - MEMORY_DUMP_OVERLAP)
                    data = data[next_offset - data_offset :]
                    data_offset = next_offset
                if indicators_end > range_start:
                    indicator_ranges.append((range_start, indicators_end))
                if keys_end > range_start:
                    key_ranges.append((range_start, keys_end))
    except OSError as exc:
        if read_errors is not None:
            read_errors.append(exc.strerror or type(exc).__name__)
    return pivots


def url_extent(start: int, end: int, run_end: int, available: int) -> dict[str, object]:
    """Marks of a URL match ``start:end`` whose characters go on to ``run_end``; none when the match is the whole URL.

    WHY: evidence: a URL value is bounded, so one that goes on is marked cut, with the length that was seen;
    ``source_length_is_minimum`` says that the URL may go on past the bytes read or the measuring bound."""
    if run_end == end:
        return {}
    return {
        "value_truncated": True,
        "source_length": run_end - start,
        "source_length_is_minimum": run_end >= available or run_end - end >= URL_TAIL_LIMIT,
    }


def collect_bitlocker_key_pivots(
    data: bytes,
    data_offset: int,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    owned: tuple[int, int],
) -> None:
    """BitLocker recovery keys of ``data``, ANSI and UTF-16LE, that start in the file range ``owned``."""
    add_ansi_bitlocker_keys(data, data_offset, pivots, seen, owned[0] - data_offset, owned[1] - data_offset)
    text, base = utf16_aligned_text(data, data_offset)
    add_utf16_bitlocker_keys(text, base, pivots, seen, (owned[0] - base + 1) // 2, (owned[1] - base + 1) // 2)


def add_ansi_bitlocker_keys(
    data: bytes, data_offset: int, pivots: list[dict[str, object]], seen: set[tuple[str, str, int]], first: int, last: int
) -> None:
    """Pivot each ANSI BitLocker recovery key that starts at a ``data`` index in ``[first, last)``."""
    for match in BITLOCKER_RECOVERY_KEY_RE.finditer(data):
        if first <= match.start() < last:
            add_memory_pivot(
                pivots,
                seen,
                pivot_type="bitlocker-recovery-key",
                value=match.group(0).decode("ascii", errors="ignore"),
                offset=data_offset + match.start(),
                evidence_strength="strong",
                sensitive=True,
            )


def add_utf16_bitlocker_keys(
    text: str, base: int, pivots: list[dict[str, object]], seen: set[tuple[str, str, int]], first: int, last: int
) -> None:
    """Pivot each UTF-16LE BitLocker recovery key that starts at a ``text`` index in ``[first, last)``."""
    for match in BITLOCKER_RECOVERY_KEY_TEXT_RE.finditer(text):
        if first <= match.start() < last:
            add_memory_pivot(
                pivots,
                seen,
                pivot_type="bitlocker-recovery-key",
                value=match.group(0),
                offset=base + (match.start() * 2),
                evidence_strength="strong",
                sensitive=True,
            )


def collect_memory_process_candidates(
    data: bytes,
    data_offset: int,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    owned: tuple[int, int] | None = None,
) -> None:
    owned = owned or (data_offset, data_offset + len(data))
    finished = _add_process_candidates(
        data.decode("latin-1", errors="ignore"),
        pivots,
        seen,
        base=data_offset,
        owned=owned,
        char_bytes=1,
        context_text=lambda start, end: decode_ansi_memory_text(data[start:end]),
        reconstruction_status="bounded-string-context",
    )
    if not finished:
        return
    text, base = utf16_aligned_text(data, data_offset)
    _add_process_candidates(
        text,
        pivots,
        seen,
        base=base,
        owned=owned,
        char_bytes=2,
        context_text=lambda start, end: text[start:end],
        reconstruction_status="bounded-utf16-string-context",
    )


def _add_process_candidates(
    text: str,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    *,
    base: int,
    owned: tuple[int, int],
    char_bytes: int,
    context_text: Callable[[int, int], str],
    reconstruction_status: str,
) -> bool:
    """Pivot each process name in ``text``; False when a candidate or pivot limit stopped the scan."""
    emitted = 0
    for match in PROCESS_NAME_TEXT_RE.finditer(text):
        if not owned[0] <= base + match.start() * char_bytes < owned[1]:
            continue
        if emitted >= MEMORY_DUMP_PROCESS_CANDIDATE_LIMIT or len(pivots) >= MEMORY_DUMP_PIVOT_LIMIT:
            return False
        process_name = match.group(0)
        if is_environment_block_value(text, match.start()):
            continue
        start = max(0, match.start() - 96)
        end = min(len(text), match.end() + 220)
        context = printable_preview(context_text(start, end))
        indicators = command_line_indicators(context)
        if process_name.lower() not in SUSPICIOUS_PROCESS_NAMES and not indicators:
            continue
        add_memory_pivot(
            pivots,
            seen,
            pivot_type="process-candidate",
            value=json.dumps(
                {
                    "process_name": process_name,
                    "command_line_preview": context,
                    "command_line_indicators": indicators,
                    "reconstruction_status": reconstruction_status,
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
            offset=base + match.start() * char_bytes,
            evidence_strength="triage",
            sensitive=False,
        )
        emitted += 1
    return True


def utf16_aligned_text(data: bytes, data_offset: int) -> tuple[str, int]:
    """Decode ``data`` as UTF-16LE from the first even absolute offset, one char per 2 bytes.

    Returns ``(text, base)`` where the raw offset of ``text[i]`` is ``base + 2 * i``. Lone or
    paired surrogates are remapped (never dropped), so match offsets stay byte-exact.
    """
    skip = data_offset & 1
    body = bytearray(data[skip:])
    if len(body) & 1:
        del body[-1]
    body[1::2] = bytes(body[1::2]).translate(UTF16_SURROGATE_HIGH_BYTES)
    return bytes(body).decode("utf-16le"), data_offset + skip


def collect_memory_pivots(
    data: bytes,
    data_offset: int,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    owned: tuple[int, int] | None = None,
) -> None:
    """Pivots of ``data`` that start in the file range ``owned`` (all of ``data`` by default)."""
    owned = owned or (data_offset, data_offset + len(data))
    first, last = owned[0] - data_offset, owned[1] - data_offset
    add_ansi_bitlocker_keys(data, data_offset, pivots, seen, first, last)
    latin_text = data.decode("latin-1")
    latin_folded = fold_case(latin_text)
    for term in MEMORY_SUSPICIOUS_TERMS:
        index = first_non_environment_index(term, latin_text, latin_folded, first, last)
        if index >= 0:
            add_memory_pivot(
                pivots,
                seen,
                pivot_type="suspicious-string",
                value=term,
                offset=data_offset + index,
                evidence_strength="triage" if term in MEMORY_HIGH_SIGNAL_TERMS else "weak",
                sensitive=False,
            )
    collect_environment_pivots(data, data_offset, pivots, seen, owned)
    for match in URL_RE.finditer(data):
        if not first <= match.start() < last:
            continue
        value = trim_indicator(match.group(0)).decode("latin-1", errors="ignore")
        if is_printf_template(value):
            continue
        context = byte_context_preview(data, match.start(), match.end())
        add_memory_pivot(
            pivots,
            seen,
            pivot_type="url",
            value=value,
            offset=data_offset + match.start(),
            evidence_strength="triage",
            sensitive=False,
            context_preview=context,
            classification=classify_memory_url(value, context),
            extent=url_extent(match.start(), match.end(), URL_TAIL_RE.match(data, match.end()).end(), len(data)),
        )
    for match in IP_RE.finditer(data):
        if not first <= match.start() < last:
            continue
        value = match.group(0).decode("ascii", errors="ignore")
        before = data[max(0, match.start() - 1) : match.start()].decode("latin-1")
        after = data[match.end() : match.end() + 2].decode("latin-1")
        context = data[max(0, match.start() - 48) : match.start()].decode("latin-1")
        following = data[match.end() : match.end() + 48].decode("latin-1")
        strength = ipv4_indicator_strength(value, before, after, context=context, following=following)
        if strength:
            add_memory_pivot(
                pivots,
                seen,
                pivot_type="ip",
                value=value,
                offset=data_offset + match.start(),
                evidence_strength=strength,
                sensitive=False,
            )
    for match in EMAIL_RE.finditer(data):
        if not first <= match.start() < last:
            continue
        value = match.group(0).decode("ascii", errors="ignore")
        context = byte_context_preview(data, match.start(), match.end())
        add_memory_pivot(
            pivots,
            seen,
            pivot_type="email",
            value=value,
            offset=data_offset + match.start(),
            evidence_strength="triage",
            sensitive=True,
            context_preview=context,
        )
    collect_utf16_memory_pivots(data, data_offset, pivots, seen, owned)


def collect_utf16_memory_pivots(
    data: bytes,
    data_offset: int,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    owned: tuple[int, int] | None = None,
) -> None:
    owned = owned or (data_offset, data_offset + len(data))
    text, base = utf16_aligned_text(data, data_offset)
    # WHY: ``text`` holds one character per two bytes from ``base``, so file offsets become character indexes.
    first, last = (owned[0] - base + 1) // 2, (owned[1] - base + 1) // 2
    add_utf16_bitlocker_keys(text, base, pivots, seen, first, last)
    folded = fold_case(text)
    for term in MEMORY_SUSPICIOUS_TERMS:
        index = first_non_environment_index(term, text, folded, first, last)
        if index >= 0:
            add_memory_pivot(
                pivots,
                seen,
                pivot_type="suspicious-string",
                value=term,
                offset=base + (index * 2),
                evidence_strength="triage" if term in MEMORY_HIGH_SIGNAL_TERMS else "weak",
                sensitive=False,
            )
    for match in ENVIRONMENT_TEXT_RE.finditer(text):
        if not first <= match.start() < last:
            continue
        add_environment_pivot(pivots, seen, match.group(1), match.group(2), base + match.start() * 2, "utf-16le")
    for match in URL_TEXT_RE.finditer(text):
        if not first <= match.start() < last or is_printf_template(match.group(0)):
            continue
        context = text_context_preview(text, match.start(), match.end())
        add_memory_pivot(
            pivots,
            seen,
            pivot_type="url",
            value=match.group(0).rstrip(".,);]"),
            offset=base + (match.start() * 2),
            evidence_strength="triage",
            sensitive=False,
            context_preview=context,
            classification=classify_memory_url(match.group(0).rstrip(".,);]"), context),
            extent=url_extent(match.start(), match.end(), URL_TEXT_TAIL_RE.match(text, match.end()).end(), len(text)),
        )
    for match in IP_TEXT_RE.finditer(text):
        if not first <= match.start() < last:
            continue
        value = match.group(0)
        strength = ipv4_indicator_strength(
            value,
            text[max(0, match.start() - 1) : match.start()],
            text[match.end() : match.end() + 2],
            context=text[max(0, match.start() - 48) : match.start()],
            following=text[match.end() : match.end() + 48],
        )
        if strength:
            add_memory_pivot(
                pivots,
                seen,
                pivot_type="ip",
                value=value,
                offset=base + (match.start() * 2),
                evidence_strength=strength,
                sensitive=False,
            )
    for match in EMAIL_TEXT_RE.finditer(text):
        if not first <= match.start() < last:
            continue
        context = text_context_preview(text, match.start(), match.end())
        add_memory_pivot(
            pivots,
            seen,
            pivot_type="email",
            value=match.group(0),
            offset=base + (match.start() * 2),
            evidence_strength="triage",
            sensitive=True,
            context_preview=context,
        )
