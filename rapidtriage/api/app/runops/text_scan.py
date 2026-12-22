"""Keyword scans over text, plain-text files, binary files and byte windows."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..helpers import optional_int_for_api
from ..search import snippet_around


def search_text_content(text: str, keywords: Sequence[str], *, limit: int, context: int) -> list[dict[str, object]]:
    matches: list[dict[str, object]] = []
    lowered = text.lower()
    for keyword in keywords:
        start = 0
        while len(matches) < limit:
            index = lowered.find(keyword, start)
            if index < 0:
                break
            line_number = text.count("\n", 0, index) + 1
            matches.append(
                {
                    "keyword": keyword,
                    "line": line_number,
                    "offset": index,
                    "snippet": snippet_around(text, index, len(keyword), context=context),
                }
            )
            start = index + max(len(keyword), 1)
        if len(matches) >= limit:
            break
    matches.sort(key=lambda item: int(item["offset"]))
    return matches


def search_plain_text_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
) -> tuple[list[dict[str, object]], bool]:
    matches: list[dict[str, object]] = []
    truncated = False
    with source_path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line_number, line in enumerate(handle, start=1):
            lowered = line.lower()
            for keyword in keywords:
                for match in re.finditer(re.escape(keyword), lowered):
                    matches.append(
                        {
                            "keyword": keyword,
                            "line": line_number,
                            "offset": match.start(),
                            "snippet": snippet_around(line.rstrip("\n"), match.start(), len(keyword), context=context),
                        }
                    )
                    if len(matches) >= limit:
                        truncated = True
                        return matches, truncated
    return matches, truncated


def search_binary_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
) -> tuple[list[dict[str, object]], bool]:
    data = source_path.read_bytes()
    lowered = data.lower()
    matches: list[dict[str, object]] = []
    for keyword in keywords:
        needle = keyword.encode("utf-8", errors="ignore").lower()
        if not needle:
            continue
        start = 0
        while len(matches) < limit:
            index = lowered.find(needle, start)
            if index < 0:
                break
            snippet_start = max(0, index - context)
            snippet_end = min(len(data), index + len(needle) + context)
            snippet = data[snippet_start:snippet_end]
            matches.append(
                {
                    "keyword": keyword,
                    "line": f"byte:{index}",
                    "offset": index,
                    "offset_hex": f"0x{index:08x}",
                    "byte_length": len(needle),
                    "snippet": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in snippet),
                    "hex_snippet": " ".join(f"{byte:02x}" for byte in snippet[:256]),
                }
            )
            start = index + max(len(needle), 1)
    matches.sort(key=lambda item: int(item["offset"]))
    return matches[:limit], len(matches) >= limit


def search_large_byte_window_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
    max_scan_bytes: int,
    resume_state: Mapping[str, object] | None = None,
) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
    stat = source_path.stat()
    file_size = stat.st_size
    start_offset = min(max(0, optional_int_for_api((resume_state or {}).get("next_offset")) or 0), file_size)
    needles = [(keyword, keyword.encode("utf-8", errors="ignore").lower()) for keyword in keywords if keyword]
    needles = [(keyword, needle) for keyword, needle in needles if needle]
    overlap = min(max((len(needle) for _, needle in needles), default=1) + context, 1_048_576)
    scan_bytes = max(1, int(max_scan_bytes))
    scan_end_offset = min(file_size, start_offset + scan_bytes)
    read_end_offset = min(file_size, scan_end_offset + overlap)
    read_length = max(0, read_end_offset - start_offset)
    matches: list[dict[str, object]] = []
    result_limit_reached = False
    last_match_offset: int | None = None
    if read_length:
        with source_path.open("rb") as handle:
            handle.seek(start_offset)
            data = handle.read(read_length)
        lowered = data.lower()
        local_start = 0
        while len(matches) < limit:
            found: tuple[int, str, bytes] | None = None
            for keyword, needle in needles:
                index = lowered.find(needle, local_start)
                if index >= 0 and (found is None or index < found[0]):
                    found = (index, keyword, needle)
            if found is None:
                break
            index, keyword, needle = found
            absolute_offset = start_offset + index
            if absolute_offset >= scan_end_offset:
                break
            snippet_start = max(0, index - context)
            snippet_end = min(len(data), index + len(needle) + context)
            snippet = data[snippet_start:snippet_end]
            matches.append(
                {
                    "keyword": keyword,
                    "line": f"byte:{absolute_offset}",
                    "offset": absolute_offset,
                    "offset_hex": f"0x{absolute_offset:08x}",
                    "byte_length": len(needle),
                    "snippet": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in snippet),
                    "hex_snippet": " ".join(f"{byte:02x}" for byte in snippet[:256]),
                }
            )
            last_match_offset = absolute_offset
            local_start = index + max(len(needle), 1)
        if len(matches) >= limit:
            result_limit_reached = True
    matches.sort(key=lambda item: int(item["offset"]))
    next_resume_state: dict[str, object] | None = None
    if result_limit_reached and last_match_offset is not None:
        next_resume_state = {
            "next_offset": min(file_size, last_match_offset + 1),
            "reason": "result-limit",
            "scanned_bytes": max(0, scan_end_offset - start_offset),
            "match_count": len(matches),
            "last_match_offset": last_match_offset,
        }
    elif scan_end_offset < file_size:
        next_resume_state = {
            "next_offset": scan_end_offset,
            "reason": "byte-scan-limit",
            "scanned_bytes": max(0, scan_end_offset - start_offset),
            "match_count": len(matches),
        }
    truncated = bool(next_resume_state)
    return matches[:limit], truncated, {
        "file_search_mode": "bounded-byte-window",
        "file_scan_start_offset": start_offset,
        "file_scan_end_offset": scan_end_offset,
        "file_scanned_bytes": max(0, scan_end_offset - start_offset),
        "file_read_ahead_bytes": max(0, read_end_offset - scan_end_offset),
        "file_size": file_size,
        "file_scan_truncated": truncated,
        "file_result_limit_reached": result_limit_reached,
        "file_resume_state": next_resume_state,
        "file_resume_requested": bool(resume_state),
    }
