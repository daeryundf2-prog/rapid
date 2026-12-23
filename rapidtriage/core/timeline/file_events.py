"""Events of files and documents."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

from ..filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from ..provider_progress import stage_tick
from .builder import STAGE_CHECK_EVENTS
from .stats import TimelineStats
from .times import _has_explicit_offset, normalize_event_time

FILE_EVENT_FIELDS: tuple[tuple[str, str], ...] = (
    ("fs_created_at", "created"),
    ("fs_modified_at", "modified"),
    ("fs_accessed_at", "accessed"),
    ("fs_changed_at", "mft-changed"),
)


# --- files / docs ------------------------------------------------------------


def extract_file_events(
    payload: Mapping[str, object],
    input_path: Path,
    *,
    stats: TimelineStats | None = None,
    file_times: dict[str, str] | None = None,
    deleted_files: dict[str, str] | None = None,
) -> list[dict[str, object]]:
    return list(iter_file_events(payload, input_path, stats=stats, file_times=file_times, deleted_files=deleted_files))


def iter_file_events(
    payload: Mapping[str, object],
    input_path: Path,
    *,
    stats: TimelineStats | None = None,
    file_times: dict[str, str] | None = None,
    deleted_files: dict[str, str] | None = None,
) -> Iterator[dict[str, object]]:
    """Events for filesystem (``fs_*``) times only.

    Acquisition-copy host times (``source_file_*``, or ``modified_at`` with
    ``modified_at_origin == "acquisition-copy"``) are counted, never
    emitted. ``file_times`` and ``deleted_files`` receive each file's modification
    time and each deleted file's original path. A legacy payload without provenance fields still yields its
    ``modified_at`` event flagged ``time_origin: unknown-legacy``.
    """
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
            date_only = len(str(raw)) == len("2026-12-23")
            if file_times is not None and field in {"fs_modified_at", "modified_at"}:
                file_times[path] = timestamp
            yield {
                "timestamp": timestamp,
                "timestamp_kind": label,
                "timezone": timezone,
                "source": "files",
                "event_type": event_type,
                "path": path,
                "input_file": str(input_path),
                "summary": f"{'삭제된 ' if deleted else ''}파일 {label}{' (날짜만 기록됨)' if date_only else ''}: {name}",
                "details": {
                    "name": candidate.get("name"),
                    "extension": candidate.get("extension"),
                    "size": candidate.get("size"),
                    "categories": list(candidate.get("categories", [])),
                    "field": field,
                    "time_origin": "unknown-legacy" if legacy else (candidate.get("modified_at_origin") or origin),
                    "is_deleted": candidate.get("is_deleted"),
                    **deleted,
                },
                "record_key": f"file:{path}",
            }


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


def _zone_label(timestamp: str) -> str:
    """Zone of a time ``iter_file_events`` put in ``file_times``: only a wall clock has no offset there."""
    return "UTC" if _has_explicit_offset(timestamp) else UNDECLARED_WALL_CLOCK_TIMEZONE


def extract_document_candidate_events(
    candidates: Sequence[object],
    input_path: Path,
    *,
    file_times: Mapping[str, str] | None = None,
    deleted_files: Mapping[str, str] | None = None,
) -> list[dict[str, object]]:
    """Document candidates have no evidence time of their own; only a known
    filesystem time of the same path (from files.json) is used."""
    events: list[dict[str, object]] = []
    for candidate in candidates:
        path = str(getattr(candidate, "path", "") or "")
        timestamp = (file_times or {}).get(path)
        if not path or not timestamp:
            continue
        deleted = _document_deletion(path, deleted_files)
        events.append(
            {
                "timestamp": timestamp,
                "timestamp_kind": "modified",
                "timezone": _zone_label(timestamp),
                "source": "docs",
                "event_type": "document-modified",
                "path": path,
                "input_file": str(input_path),
                "summary": f"{'삭제된 ' if deleted else ''}문서 수정: {Path(path).name}",
                "details": {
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
    file_times: Mapping[str, str] | None = None,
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
        timestamp = (file_times or {}).get(path)
        if timestamp is None:
            continue
        candidate = candidates_by_path.get(path, {})
        matched_keywords = [str(keyword) for keyword in result.get("matched_keywords", [])]
        kind = str(result.get("kind", candidate.get("kind", "")))
        events.append(
            {
                "timestamp": timestamp,
                "timestamp_kind": "modified",
                "timezone": _zone_label(timestamp),
                "source": "docs",
                "event_type": "document-keyword-hit",
                "path": path,
                "input_file": str(input_path),
                "summary": build_document_summary(path, matched_keywords),
                "details": {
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
