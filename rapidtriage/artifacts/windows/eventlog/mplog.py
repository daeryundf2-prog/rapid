"""Defender MPLog scan, detection and exclusion rows."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._walk import sorted_evidence_files
from .constants import (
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
        if path.suffix.lower() == ".log" and MPLOG_FILENAME_RE.match(path.name):
            yield path


def mplog_event_kind(body: str) -> str:
    lowered = body.lower()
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
    return match.group(0) if match else ""


def decode_mplog_text(data: bytes) -> str:
    # WHY: real MPLog files are UTF-16LE evidence; fall back for BOM-less synthetic fixtures.
    looks_utf16le = data.startswith(b"\xff\xfe") or (
        len(data) >= 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00"
    )
    if looks_utf16le:
        # WHY: a log copied while Defender writes it can end in half a code unit; the encoding of the rest stands.
        return data.decode("utf-16-le", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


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
    text = decode_mplog_text(data)
    index = 0
    for raw_line in text.splitlines():
        line = raw_line.strip("\ufeff \t\r")
        if not line:
            continue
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
                **({"timestamp": match.group("time"), "timestamp_kind": "event"} if match.group("time").endswith("Z") else {}),
                "event_kind": mplog_event_kind(body),
                "path": mplog_path_from_body(body),
                "raw_preview": line[:240],
                "source_index": index,
            },
        )
