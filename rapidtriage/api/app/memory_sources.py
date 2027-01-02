"""Run-output rows behind case-memory sources (``core.case_db.case_memory``): read, hash, re-check.

A memory source cites a row by its run locator (the console's ``row=`` value). When the note is
written the row is read from the run output and hashed with ``core.case.source_row_sha256`` (the
bookmark digest); ``verify`` reads it again and compares. Rows are read the way the grid serves
them: a large output through its row index, artifacts through their JSONL records (expanded with
the payload's profiles), analysis-workbench rows from the analysis output.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from fastapi import HTTPException

from ...core.artifact_profiles import read_payload_record
from ...core.case import (
    PATH_KEYS,
    TIMESTAMP_KEYS,
    build_bookmark_summary,
    find_first_string,
    source_row_sha256,
)
from ...core.case_db.case_memory import UNRESOLVED_TARGET, MemorySource
from ...core.case_db.run_locator import location_source, parse_ordinal
from ...core.emptied_results import EMPTIED_NAME, is_row
from ...core.jobs import OutputJsonCache, RunJobStore
from .analyses import read_analysis_row
from .json_rows import JsonLayoutError, large_output_index

SUMMARY_MAX = 200


class RunRows:
    """One request's reader of a run's output rows (each row read once)."""

    def __init__(self, store: RunJobStore, run_id: str, output_dir: Path | None) -> None:
        self.store = store
        self.run_id = run_id
        self.output_dir = output_dir
        # WHY: a new memory request must check the bytes even when the grid has a warm cache.
        self._outputs = OutputJsonCache()
        self._cache: dict[tuple[str, str, str], Mapping[str, object] | None] = {}

    def read(self, collection: str, kind: str, locator: str) -> Mapping[str, object] | None:
        key = (collection, kind, locator)
        if key not in self._cache:
            try:
                self._cache[key] = self._read(collection, kind, locator)
            except (KeyError, RuntimeError, OSError, ValueError, JsonLayoutError):
                self._cache[key] = None
        return self._cache[key]

    def _read(self, collection: str, kind: str, locator: str) -> Mapping[str, object] | None:
        if collection == "analysis":
            index = parse_ordinal(locator.removeprefix("/rows/")) if locator.startswith("/rows/") else None
            if index is None or self.output_dir is None:
                return None
            found = read_analysis_row(self.output_dir, kind, index)
            return found[1] if found is not None else None
        cited = location_source({"collection": collection, "kind": kind, "locator": locator})
        if cited is None:
            return None
        output_name, pointer = cited
        parts = pointer.split("/")
        index = parse_ordinal(parts[2]) if len(parts) == 3 else None
        if index is None:
            return None
        member = parts[1]
        path = self.store.output_path(self.run_id, output_name)
        if output_name.startswith("artifacts_"):
            payload = self._outputs.read(path)
            return read_payload_record(payload, index, payload_path=path)
        large = large_output_index(path)
        if large is not None and large.count(member) is not None:
            rows: object = large.rows(member, index, index + 1)
            row = rows[0] if isinstance(rows, list) and rows else None
            return row if isinstance(row, Mapping) else None
        items = self._outputs.read(path).get(member)
        row = items[index] if isinstance(items, list) and index < len(items) else None
        return row if isinstance(row, Mapping) else None


def describe_row(row: Mapping[str, object], locator: str) -> dict[str, str]:
    """What a note shows of a cited row: its digest, event type, time and a one-line summary."""
    event_type = row.get("event_type") or row.get("artifact_type") or ""
    summary = build_bookmark_summary(row, find_first_string(row, PATH_KEYS), locator)
    return {
        "row_sha256": source_row_sha256(row),
        "event_type": str(event_type) if isinstance(event_type, str) else "",
        "row_time": find_first_string(row, TIMESTAMP_KEYS) or "",
        "summary": " ".join(summary.split())[:SUMMARY_MAX],
    }


def memory_sources(rows: RunRows, targets: Iterable[Mapping[str, object]]) -> list[MemorySource]:
    """Resolved targets (``target_type``/``target_id`` + locator) -> sources with the row's digest.

    A target whose run-output row cannot be read is a 400 naming it (the locator resolved in the
    case DB, so the run output is missing or unreadable)."""
    sources: list[MemorySource] = []
    for target in targets:
        collection = str(target.get("collection") or "")
        kind = str(target.get("kind") or "")
        locator = str(target.get("locator") or "")
        row = rows.read(collection, kind, locator)
        if row is None:
            raise HTTPException(status_code=400, detail=f"근거 행을 처리 작업 출력에서 읽을 수 없습니다: {collection}:{kind}:{locator}")
        described = describe_row(row, locator)
        sources.append(
            MemorySource(
                collection=collection,
                kind=kind,
                locator=locator,
                target_type=str(target["target_type"]),
                target_id=str(target["target_id"]),
                row_sha256=described["row_sha256"],
                event_type=described["event_type"],
                row_time=described["row_time"],
            )
        )
    return sources


def check_source(rows: RunRows, source: Mapping[str, object]) -> dict[str, object]:
    """Re-read a cited row: ``ok`` (same digest), ``hash-mismatch``, ``row-missing`` or ``unresolved``."""
    if source.get("target_type") == UNRESOLVED_TARGET:
        return {"status": "unresolved", "row_sha256_matches": False}
    locator = str(source.get("locator") or "")
    row = rows.read(str(source.get("collection") or ""), str(source.get("kind") or ""), locator)
    if row is None:
        return {"status": "row-missing", "row_sha256_matches": False}
    current = describe_row(row, locator)
    matches = current["row_sha256"] == source.get("row_sha256") or (
        rows.output_dir is not None and is_row(rows.output_dir / EMPTIED_NAME, current["row_sha256"], source.get("row_sha256"))
    )
    return {"status": "ok" if matches else "hash-mismatch", "row_sha256_matches": matches, "current": current}
