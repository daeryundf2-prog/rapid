"""Bounded scan of a memory dump for processes, URLs, addresses and keys."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Sequence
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
    URL_TEXT_RE,
)
from .pivot_values import (
    add_environment_pivot,
    add_memory_pivot,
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


def scan_memory_dump(path: Path, scan_ranges: list[tuple[int, int]]) -> list[dict[str, object]]:
    """Pivots whose first byte lies in one of ``scan_ranges``.

    Each chunk is searched together with ``MEMORY_DUMP_OVERLAP`` bytes on both sides, also outside the range, and
    reports only the values that start in it: a value on a seam is read whole, once, with the text around it.
    """
    pivots: list[dict[str, object]] = []
    seen: set[tuple[str, str, int]] = set()
    try:
        with path.open("rb") as handle:
            for start, end in scan_ranges:
                data = b""
                data_offset = max(0, start - MEMORY_DUMP_OVERLAP)
                handle.seek(data_offset)
                while start < end and len(pivots) < MEMORY_DUMP_PIVOT_LIMIT:
                    owned = (start, min(end, start + MEMORY_DUMP_CHUNK_SIZE))
                    data += handle.read(owned[1] + MEMORY_DUMP_OVERLAP - data_offset - len(data))
                    if data_offset + len(data) <= start:
                        break
                    collect_memory_pivots(data, data_offset, pivots, seen, owned)
                    collect_memory_process_candidates(data, data_offset, pivots, seen, owned)
                    start = owned[1]
                    next_offset = max(data_offset, start - MEMORY_DUMP_OVERLAP)
                    data = data[next_offset - data_offset :]
                    data_offset = next_offset
    except OSError:
        return pivots
    return pivots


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
    _add_pivots(
        # WHY: format: latin-1 gives one character per byte, so match offsets in ``data`` are also indexes of this text.
        data.decode("latin-1"),
        [pattern.finditer(data) for pattern in (BITLOCKER_RECOVERY_KEY_RE, URL_RE, IP_RE, EMAIL_RE)],
        pivots,
        seen,
        base=data_offset,
        owned=owned,
        char_bytes=1,
        add_environment=lambda: collect_environment_pivots(data, data_offset, pivots, seen, owned),
        url_end="'",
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

    def add_environment() -> None:
        for match in ENVIRONMENT_TEXT_RE.finditer(text):
            offset = base + match.start() * 2
            if owned[0] <= offset < owned[1]:
                add_environment_pivot(pivots, seen, match.group(1), match.group(2), offset, "utf-16le")

    _add_pivots(
        text,
        [
            pattern.finditer(text)
            for pattern in (BITLOCKER_RECOVERY_KEY_TEXT_RE, URL_TEXT_RE, IP_TEXT_RE, EMAIL_TEXT_RE)
        ],
        pivots,
        seen,
        base=base,
        owned=owned,
        char_bytes=2,
        add_environment=add_environment,
    )


def _add_pivots(
    text: str,
    matches: Sequence[Iterator[re.Match]],
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    *,
    base: int,
    owned: tuple[int, int],
    char_bytes: int,
    add_environment: Callable[[], None],
    url_end: str | None = None,
) -> None:
    """Add the recovery key, URL, address and mail ``matches`` in ``text`` and its suspicious terms.

    The character ``text[i]`` is at the file offset ``base + i * char_bytes``. A URL stops at ``url_end``.
    """
    first, last = ((edge - base + char_bytes - 1) // char_bytes for edge in owned)
    keys, urls, addresses, mails = (
        (match.span() for match in found if first <= match.start() < last) for found in matches
    )

    def add(pivot_type: str, value: str, start: int, strength: str, **fields: object) -> None:
        add_memory_pivot(
            pivots,
            seen,
            pivot_type=pivot_type,
            value=value,
            offset=base + start * char_bytes,
            evidence_strength=strength,
            sensitive=pivot_type in {"bitlocker-recovery-key", "email"},
            **fields,
        )

    for start, end in keys:
        add("bitlocker-recovery-key", text[start:end], start, "strong")
    folded = fold_case(text)
    for term in MEMORY_SUSPICIOUS_TERMS:
        index = first_non_environment_index(term, text, folded, first, last)
        if index >= 0:
            add("suspicious-string", term, index, "triage" if term in MEMORY_HIGH_SIGNAL_TERMS else "weak")
    add_environment()
    for start, end in urls:
        value = text[start:end].split(url_end, 1)[0] if url_end else text[start:end]
        value = value.rstrip(".,);]")
        if not is_printf_template(value):
            context = text_context_preview(text, start, end)
            add("url", value, start, "triage", context_preview=context, classification=classify_memory_url(value, context))
    for start, end in addresses:
        value = text[start:end]
        strength = ipv4_indicator_strength(
            value,
            text[max(0, start - 1) : start],
            text[end : end + 2],
            context=text[max(0, start - 48) : start],
            following=text[end : end + 48],
        )
        if strength:
            add("ip", value, start, strength)
    for start, end in mails:
        add("email", text[start:end], start, "triage", context_preview=text_context_preview(text, start, end))
