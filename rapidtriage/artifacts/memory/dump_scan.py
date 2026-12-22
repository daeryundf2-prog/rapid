"""Bounded scan of a memory dump for processes, URLs, addresses and keys."""

from __future__ import annotations

import json
from pathlib import Path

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
    UTF16_SURROGATE_HIGH_BYTES,
)
from .pivot_values import (
    add_environment_pivot,
    add_memory_pivot,
    byte_context_preview,
    collect_environment_pivots,
    command_line_indicators,
    decode_ansi_memory_text,
    first_non_environment_index,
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


def scan_memory_dump(path: Path, scan_ranges: list[tuple[int, int]]) -> list[dict[str, object]]:
    pivots: list[dict[str, object]] = []
    seen: set[tuple[str, str, int]] = set()
    try:
        with path.open("rb") as handle:
            for start, end in scan_ranges:
                handle.seek(start)
                remaining = end - start
                previous_tail = b""
                current_offset = start
                while remaining > 0 and len(pivots) < MEMORY_DUMP_PIVOT_LIMIT:
                    chunk = handle.read(min(MEMORY_DUMP_CHUNK_SIZE, remaining))
                    if not chunk:
                        break
                    data = previous_tail + chunk
                    data_offset = current_offset - len(previous_tail)
                    collect_memory_pivots(data, data_offset, pivots, seen)
                    collect_memory_process_candidates(data, data_offset, pivots, seen)
                    previous_tail = data[-MEMORY_DUMP_OVERLAP:]
                    current_offset += len(chunk)
                    remaining -= len(chunk)
    except OSError:
        return pivots
    return pivots


def collect_memory_process_candidates(
    data: bytes,
    data_offset: int,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
) -> None:
    text = data.decode("latin-1", errors="ignore")
    emitted = 0
    for match in PROCESS_NAME_TEXT_RE.finditer(text):
        if emitted >= MEMORY_DUMP_PROCESS_CANDIDATE_LIMIT or len(pivots) >= MEMORY_DUMP_PIVOT_LIMIT:
            return
        process_name = match.group(0)
        if is_environment_block_value(text, match.start()):
            continue
        start = max(0, match.start() - 96)
        end = min(len(text), match.end() + 220)
        context = printable_preview(decode_ansi_memory_text(data[start:end]))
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
                    "reconstruction_status": "bounded-string-context",
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
            offset=data_offset + match.start(),
            evidence_strength="triage",
            sensitive=False,
        )
        emitted += 1
    collect_utf16_process_candidates(data, data_offset, pivots, seen)


def collect_utf16_process_candidates(
    data: bytes,
    data_offset: int,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
) -> None:
    text, base = utf16_aligned_text(data, data_offset)
    emitted = 0
    for match in PROCESS_NAME_TEXT_RE.finditer(text):
        if emitted >= MEMORY_DUMP_PROCESS_CANDIDATE_LIMIT or len(pivots) >= MEMORY_DUMP_PIVOT_LIMIT:
            return
        process_name = match.group(0)
        if is_environment_block_value(text, match.start()):
            continue
        start = max(0, match.start() - 96)
        end = min(len(text), match.end() + 220)
        context = printable_preview(text[start:end])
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
                    "reconstruction_status": "bounded-utf16-string-context",
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
            offset=base + (match.start() * 2),
            evidence_strength="triage",
            sensitive=False,
        )
        emitted += 1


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
) -> None:
    for match in BITLOCKER_RECOVERY_KEY_RE.finditer(data):
        value = match.group(0).decode("ascii", errors="ignore")
        add_memory_pivot(
            pivots,
            seen,
            pivot_type="bitlocker-recovery-key",
            value=value,
            offset=data_offset + match.start(),
            evidence_strength="strong",
            sensitive=True,
        )
    latin_text = data.decode("latin-1")
    for term in MEMORY_SUSPICIOUS_TERMS:
        index = first_non_environment_index(term, latin_text)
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
    collect_environment_pivots(data, data_offset, pivots, seen)
    for match in URL_RE.finditer(data):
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
        )
    for match in IP_RE.finditer(data):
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
    collect_utf16_memory_pivots(data, data_offset, pivots, seen)


def collect_utf16_memory_pivots(
    data: bytes,
    data_offset: int,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
) -> None:
    text, base = utf16_aligned_text(data, data_offset)
    for match in BITLOCKER_RECOVERY_KEY_TEXT_RE.finditer(text):
        add_memory_pivot(
            pivots,
            seen,
            pivot_type="bitlocker-recovery-key",
            value=match.group(0),
            offset=base + (match.start() * 2),
            evidence_strength="strong",
            sensitive=True,
        )
    for term in MEMORY_SUSPICIOUS_TERMS:
        index = first_non_environment_index(term, text)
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
        add_environment_pivot(pivots, seen, match.group(1), match.group(2), base + match.start() * 2, "utf-16le")
    for match in URL_TEXT_RE.finditer(text):
        if is_printf_template(match.group(0)):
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
        )
    for match in IP_TEXT_RE.finditer(text):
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
