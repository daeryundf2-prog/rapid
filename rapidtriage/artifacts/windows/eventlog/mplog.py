"""Defender MPLog scan, detection and exclusion rows."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._walk import sorted_evidence_files
from .constants import (
    MPLOG_DEFENDER_NAME_RE,
    MPLOG_FILENAME_RE,
    MPLOG_LINE_RE,
    MPLOG_PARSER_VERSION,
    MPLOG_PATH_RE,
    PROVIDER_NAME,
)
from .values import event_record, resolved_path_text


def candidate_mplog_paths(root: Path) -> Iterable[Path]:
    # WHY: Support/MPLog-*.log carries scan/detection/exclusion evidence even without winevt presence.
    for path in sorted_evidence_files(root):
        if path.suffix.lower() != ".log" or not MPLOG_FILENAME_RE.match(path.name):
            continue
        # WHY: another program can write an mplog-*.log; away from the Defender folder only Defender's own name form counts.
        at_home = path.parent.name.casefold() == "support" and path.parent.parent.name.casefold() == "windows defender"
        if at_home or MPLOG_DEFENDER_NAME_RE.match(path.name):
            yield path


def mplog_event_kind(body: str) -> str:
    match = MPLOG_PATH_RE.search(body)
    lowered = (body[:match.start()] if match else body).lower()
    if "exclusion" in lowered:
        return "exclusion"
    if "process image" in lowered or "image path" in lowered:
        return "process-image"
    if "scan" in lowered:
        return "scan"
    if "threat name" in lowered or "remediation" in lowered or "detect" in lowered:
        return "detection"
    return "other"


def mplog_path_from_body(body: str) -> str:
    match = MPLOG_PATH_RE.search(body)
    if not match:
        return ""
    text = match.group(0)
    if match.start() and body[match.start() - 1] == '"':
        text = text.partition('"')[0]
    return text.rstrip()


def decode_mplog_text(data: bytes) -> tuple[str, str, list[str]]:
    """``(text, encoding, decode notes)``.

    WHY: real MPLog files are UTF-16LE; a copy taken while the log grew can end in an odd byte, and a file name can
    hold an unpaired surrogate. Neither makes the log another encoding: the odd byte is left out and the bad unit is
    shown as U+FFFD, each said in the notes. The UTF-8/Latin-1 fallback is for BOM-less synthetic fixtures."""
    looks_utf16le = data.startswith(b"\xff\xfe") or (
        len(data) >= 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00"
    )
    if looks_utf16le:
        notes: list[str] = []
        if len(data) % 2:
            notes.append(f"odd-trailing-byte-left-out:{data[-1:].hex()}")
            data = data[:-1]
        try:
            text = data.decode("utf-16-le")
        except UnicodeDecodeError:
            text = data.decode("utf-16-le", errors="replace")
            notes.append("invalid-utf16-replaced")
        return text, "utf-16le", notes
    try:
        return data.decode("utf-8"), "utf-8", []
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1", []


def collect_mplog_events(path: Path) -> Iterable[ArtifactRecord]:
    common = {
        "parser": "windows-defender-mplog",
        "parser_version": MPLOG_PARSER_VERSION,
        "source_format": "defender-mplog",
        "source_path": resolved_path_text(path),
    }
    try:
        data = path.read_bytes()
    except OSError as exc:
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="defender-mplog-file",
            path=resolved_path_text(path),
            supported=False,
            details={**common, "error": str(exc), "coverage_status": "unreadable"},
        )
        return
    # WHY: the evidence hash comes from the same bytes the rows are parsed from (one open of the source file).
    common["source_hashes"] = {"sha256": hashlib.sha256(data).hexdigest()}
    text, encoding, notes = decode_mplog_text(data)
    replaced = "invalid-utf16-replaced" in notes
    index = 0
    lines = 0
    for raw_line in text.splitlines():
        line = raw_line.strip("\ufeff \t\r")
        if not line:
            continue
        lines += 1
        match = MPLOG_LINE_RE.match(line)
        if not match:
            continue
        index += 1
        body = match.group("body")
        yield event_record(
            path,
            "defender-mplog-event",
            {
                **common,
                "time": match.group("time"),
                "event_kind": mplog_event_kind(body),
                "path": mplog_path_from_body(body),
                "raw_preview": line[:240],
                "source_index": index,
                **({"line_decode_status": "invalid-utf16-replaced"} if replaced and "\ufffd" in line else {}),
            },
        )
    # WHY: a log whose lines do not match the MPLog format is told, with its counts, instead of leaving no row at all.
    yield ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="defender-mplog-file",
        path=resolved_path_text(path),
        supported=True,
        details={
            **common,
            "coverage_status": "parsed" if index else "no-mplog-lines-recognized",
            "text_encoding": encoding,
            "decode_notes": notes,
            "line_count": lines,
            "event_count": index,
            "unrecognized_line_count": lines - index,
        },
    )
