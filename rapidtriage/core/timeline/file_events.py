"""Events of files and documents."""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from ..evidence_json import decimal_number
from ..extraction_failures import is_extraction_root
from ..filetime import (
    UNDECLARED_WALL_CLOCK_TIMEZONE,
    event_timestamp_utc_ticks,
    is_date_only,
)
from ..provider_progress import stage_tick
from .builder import STAGE_CHECK_EVENTS
from .stats import TimelineStats
from .times import DATE_ONLY_NOTE, _has_explicit_offset, normalize_event_time

FILE_EVENT_FIELDS: tuple[tuple[str, str], ...] = (
    ("fs_created_at", "created"),
    ("fs_modified_at", "modified"),
    ("fs_accessed_at", "accessed"),
    ("fs_changed_at", "mft-changed"),
)
# WHY: rows of the $MFT collector come from the first 16 MiB of the evidence $MFT, 16,384 records of the usual 1 KiB.
MFT_RECORDS_KEPT = 65_536


class ListedMftRecords:
    """The files whose events carry the times of their ``$MFT`` record, so its own row does not repeat them."""

    def __init__(self) -> None:
        self._files: dict[tuple[str, int], tuple[str, tuple[int, ...]]] = {}

    def add(self, mft_path: str, candidate: Mapping[str, object], record_key: str, times: Sequence[str]) -> None:
        recovery = candidate.get("recovery")
        number = recovery.get("mft_ref") if isinstance(recovery, Mapping) else None
        if type(number) is int and 0 <= number < MFT_RECORDS_KEPT:
            ticks = tuple(tick for time in times if (tick := event_timestamp_utc_ticks(time)[0]) is not None)
            self._files.setdefault((os.path.normcase(mft_path), number), (record_key, ticks))

    def same_event(self, mft_path: str, details: Mapping[str, object], timestamp: str) -> str | None:
        """File key for a trusted record with the same 100 ns timestamp."""
        number = decimal_number(str(details.get("record_number")))
        if details.get("record_number_trusted") is False or number is None:
            return None
        record_key, times = self._files.get((os.path.normcase(mft_path), number), ("", ()))
        return record_key if times and event_timestamp_utc_ticks(timestamp)[0] in times else None


# --- files / docs ------------------------------------------------------------


class FileDate(NamedTuple):
    timestamp: str
    timezone: str


def _document_time(value: str | FileDate) -> tuple[str, str, bool]:
    if isinstance(value, FileDate):
        return value.timestamp, value.timezone, True
    zone = "UTC" if _has_explicit_offset(value) else UNDECLARED_WALL_CLOCK_TIMEZONE
    return value, zone, False


def extract_file_events(
    payload: Mapping[str, object],
    input_path: Path,
    *,
    stats: TimelineStats | None = None,
    file_times: dict[str, str | FileDate] | None = None,
    deleted_files: dict[str, str] | None = None,
) -> list[dict[str, object]]:
    return list(iter_file_events(payload, input_path, stats=stats, file_times=file_times, deleted_files=deleted_files))


def iter_file_events(
    payload: Mapping[str, object],
    input_path: Path,
    *,
    stats: TimelineStats | None = None,
    file_times: dict[str, str | FileDate] | None = None,
    deleted_files: dict[str, str] | None = None,
    mft_records: ListedMftRecords | None = None,
) -> Iterator[dict[str, object]]:
    """Events for filesystem (``fs_*``) times only.

    Acquisition-copy host times (``source_file_*``, or ``modified_at`` with
    ``modified_at_origin == "acquisition-copy"``) are counted, never
    emitted. ``file_times`` and ``deleted_files`` receive each file's modification
    time and each deleted file's original path. A legacy payload without provenance fields still yields its
    ``modified_at`` event flagged ``time_origin: unknown-legacy``. ``mft_records`` learns the events of
    files listed from an ``$MFT``.
    """
    root = Path(str(payload.get("root") or ""))
    mft_path = str((root.parent if is_extraction_root(root.parent) else root) / "$MFT")
    candidates = payload.get("candidates", [])
    for index, candidate in enumerate(candidates):
        if index % STAGE_CHECK_EVENTS == 0 and stage_tick("타임라인 만드는 중 · 파일", index, len(candidates)):
            break
        if not isinstance(candidate, dict):
            continue
        path = str(candidate.get("path", ""))
        name = str(candidate.get("name") or Path(path).name)
        deleted = _deletion(candidate)
        if deleted and deleted_files is not None:
            deleted_files[path] = str(deleted.get("original_path", ""))
        fields: list[tuple[str, str, object]] = [
            (field, label, candidate.get(field)) for field, label in FILE_EVENT_FIELDS if candidate.get(field)
        ]
        origin = str(candidate.get("time_origin") or "")
        legacy = "modified_at_origin" not in candidate and "time_origin" not in candidate
        if not fields:
            if legacy and candidate.get("modified_at"):
                fields = [("modified_at", "modified", candidate.get("modified_at"))]
                if stats is not None:
                    stats.legacy_file_time_events += 1
            elif stats is not None and (candidate.get("source_file_mtime") or origin == "acquisition-copy"):
                stats.copy_time_candidates += 1
        listed: list[str] = []
        for field, label, raw in fields:
            event_type = f"file-{label}"
            normalized = normalize_event_time(
                raw,
                stats=stats,
                event_type=event_type,
                field_path=f"files.{field}",
                timezone=str(candidate.get("fs_timezone") or "UTC"),
            )
            if normalized is None:
                continue
            timestamp, timezone, _source_timezone = normalized
            # WHY: FAT stores the day of the last access only; midnight here is not a recorded time.
            date_only = is_date_only(raw)
            if file_times is not None and field in {"fs_modified_at", "modified_at"}:
                file_times[path] = FileDate(timestamp, timezone) if date_only else timestamp
            if timezone == "UTC" and not date_only:
                listed.append(timestamp)
            yield {
                "timestamp": timestamp,
                "timestamp_kind": label,
                "timezone": timezone,
                "source": "files",
                "event_type": event_type,
                "path": path,
                "input_file": str(input_path),
                "summary": f"{'삭제된 ' if deleted else ''}파일 {label}{DATE_ONLY_NOTE if date_only else ''}: {name}",
                "details": {
                    "name": candidate.get("name"),
                    "extension": candidate.get("extension"),
                    "size": candidate.get("size"),
                    "categories": list(candidate.get("categories", [])),
                    "field": field,
                    "time_origin": "unknown-legacy" if legacy else (candidate.get("modified_at_origin") or origin),
                    "is_deleted": candidate.get("is_deleted"),
                    **({"time_precision": "date"} if date_only else {}),
                    **deleted,
                },
                "record_key": f"file:{path}",
            }
        if listed and mft_records is not None:
            mft_records.add(mft_path, candidate, f"file:{path}", listed)


def _deletion(candidate: Mapping[str, object]) -> dict[str, object]:
    """``is_deleted`` and where the file was before; its events' path is that of the recovered copy."""
    if candidate.get("is_deleted") is not True:
        return {}
    recovery = candidate.get("recovery")
    facts = recovery if isinstance(recovery, Mapping) else {}
    known = {"original_path": facts.get("original_relative_path"), "content_state": facts.get("content_state")}
    return {"is_deleted": True, **{key: value for key, value in known.items() if value}}


def _document_deletion(path: str, deleted_files: Mapping[str, str] | None) -> dict[str, object]:
    original = (deleted_files or {}).get(path)
    return {} if original is None else {"is_deleted": True, **({"original_path": original} if original else {})}


def extract_document_candidate_events(
    candidates: Sequence[object],
    input_path: Path,
    *,
    file_times: Mapping[str, str | FileDate] | None = None,
    deleted_files: Mapping[str, str] | None = None,
) -> list[dict[str, object]]:
    """Document candidates have no evidence time of their own; only a known
    filesystem time of the same path (from files.json) is used."""
    events: list[dict[str, object]] = []
    for candidate in candidates:
        path = str(getattr(candidate, "path", "") or "")
        modified = (file_times or {}).get(path)
        if not path or not modified:
            continue
        timestamp, timezone, date_only = _document_time(modified)
        deleted = _document_deletion(path, deleted_files)
        events.append(
            {
                "timestamp": timestamp,
                "timestamp_kind": "modified",
                "timezone": timezone,
                "source": "docs",
                "event_type": "document-modified",
                "path": path,
                "input_file": str(input_path),
                "summary": f"{'삭제된 ' if deleted else ''}문서 수정: {Path(path).name}" + (DATE_ONLY_NOTE if date_only else ""),
                "details": {
                    **({"time_precision": "date"} if date_only else {}),
                    "kind": str(getattr(candidate, "kind", "")),
                    "size": getattr(candidate, "size", None),
                    **deleted,
                },
                "record_key": f"doc:{path}",
            }
        )
    return events


def extract_docs_events(
    payload: Mapping[str, object],
    input_path: Path,
    *,
    file_times: Mapping[str, str | FileDate] | None = None,
    deleted_files: Mapping[str, str] | None = None,
) -> list[dict[str, object]]:
    """Keyword hits placed at the document's filesystem modified time (when known)."""
    events: list[dict[str, object]] = []
    candidates_by_path = {
        str(candidate.get("path")): candidate
        for candidate in payload.get("candidates", [])
        if isinstance(candidate, dict) and candidate.get("path")
    }
    for result in payload.get("results", []):
        if not isinstance(result, dict):
            continue
        path = str(result.get("path", ""))
        modified = (file_times or {}).get(path)
        if modified is None:
            continue
        timestamp, timezone, date_only = _document_time(modified)
        candidate = candidates_by_path.get(path, {})
        matched_keywords = [str(keyword) for keyword in result.get("matched_keywords", [])]
        kind = str(result.get("kind", candidate.get("kind", "")))
        events.append(
            {
                "timestamp": timestamp,
                "timestamp_kind": "modified",
                "timezone": timezone,
                "source": "docs",
                "event_type": "document-keyword-hit",
                "path": path,
                "input_file": str(input_path),
                "summary": build_document_summary(path, matched_keywords) + (DATE_ONLY_NOTE if date_only else ""),
                "details": {
                    **({"time_precision": "date"} if date_only else {}),
                    "kind": kind,
                    "matched_keywords": matched_keywords,
                    "preview": result.get("preview"),
                    "size": result.get("size", candidate.get("size")),
                    **_document_deletion(path, deleted_files),
                },
            }
        )
    return events


def build_document_summary(path: str, matched_keywords: Sequence[str]) -> str:
    label = Path(path).name or path
    if matched_keywords:
        return f"Document keyword hit: {label} ({', '.join(matched_keywords)})"
    return f"Document keyword hit: {label}"
