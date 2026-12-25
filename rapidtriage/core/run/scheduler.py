"""Worker limit, order and outcome of a run's parsers."""

from __future__ import annotations

import os
from collections.abc import (
    Mapping,
    Sequence,
)
from pathlib import Path

from ..docs import MANIFEST_COLLECT_MAX_WORKERS, manifest_collect_workers

__all__ = [
    "artifact_scheduler_workers",
    "build_parser_scheduler_manifest",
    "build_scheduler_event",
]


def artifact_scheduler_workers(kinds: Sequence[str]) -> int:
    # Same bounded policy as the manifest stage's parallel provider collection.
    return manifest_collect_workers(len(tuple(kinds)))


def artifact_scheduler_worker_source(kinds: Sequence[str], max_workers: int) -> str:
    """How ``cpu_worker_limit`` was derived (same formula as
    :func:`artifact_scheduler_workers`), with the values of this run."""
    scheduled = len(tuple(kinds))
    cpu_count = os.cpu_count() or 4
    limited = max_workers < artifact_scheduler_workers(kinds)
    memory = f", free memory for {max_workers} worker processes" if limited else ""
    return (
        f"min({MANIFEST_COLLECT_MAX_WORKERS}, cpu_count={cpu_count}, scheduled parser kinds={scheduled}{memory}) = {max_workers}"
    )


def build_scheduler_event(
    *,
    kind: str,
    output_path: Path,
    status: str,
    reused: bool,
    queued_order: int,
    output_order: int,
    payload: Mapping[str, object],
    started_at: str | None,
    completed_at: str | None,
    duration_ms: int,
    delta_merged: bool = False,
) -> dict[str, object]:
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    parser_errors = payload.get("parser_errors") if isinstance(payload.get("parser_errors"), list) else []
    return {
        "kind": kind,
        "status": status,
        "reused": reused,
        "delta_merged": delta_merged,
        "queued_order": queued_order,
        "deterministic_output_order": output_order,
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "output_path": str(output_path),
        "artifact_count": int(summary.get("artifact_count") or 0),
        "parser_error_count": int(summary.get("parser_error_count") or len(parser_errors) or 0),
        "error_hashes": [
            str(error.get("error_hash"))
            for error in parser_errors
            if isinstance(error, Mapping) and error.get("error_hash")
        ],
    }


def build_parser_scheduler_manifest(
    *,
    kinds: Sequence[str],
    max_workers: int,
    events: Sequence[Mapping[str, object]],
    pending_count: int,
) -> dict[str, object]:
    sorted_events = sorted(
        (dict(event) for event in events),
        key=lambda item: (int(item.get("deterministic_output_order") or 0), str(item.get("kind") or "")),
    )
    return {
        "strategy": "parallel-threaded-deterministic-output",
        "scheduled_count": len(tuple(kinds)),
        "pending_count": pending_count,
        "completed_count": sum(1 for event in sorted_events if event.get("status") == "completed"),
        "reused_count": sum(1 for event in sorted_events if event.get("reused")),
        "delta_merged_count": sum(1 for event in sorted_events if event.get("delta_merged")),
        "error_count": sum(int(event.get("parser_error_count") or 0) for event in sorted_events),
        "max_workers": max_workers,
        "deterministic_output_order": list(kinds),
        "deterministic_order_verified": [str(event.get("kind") or "") for event in sorted_events]
        == list(kinds)[: len(sorted_events)],
        "resource_policy": {
            "cpu_worker_limit": max_workers,
            "worker_limit_source": artifact_scheduler_worker_source(kinds, max_workers),
        },
        "events": sorted_events,
    }
