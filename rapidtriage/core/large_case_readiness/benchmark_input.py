"""SQLite FTS benchmark JSON attached as evidence."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ..benchmark import scale_label
from ..benchmark_fts import SQLITE_FTS_BENCHMARK_VERSION
from .constants import LargeCaseReadinessError


def load_sqlite_fts_benchmark(path: Path) -> dict[str, object]:
    if not path.is_file():
        raise LargeCaseReadinessError(f"SQLite FTS benchmark JSON not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, Mapping):
        raise LargeCaseReadinessError(f"SQLite FTS benchmark JSON must be an object: {path}")
    if payload.get("profile_version") != SQLITE_FTS_BENCHMARK_VERSION:
        raise LargeCaseReadinessError(
            f"unsupported benchmark profile_version in {path}: {payload.get('profile_version')}; "
            f"expected {SQLITE_FTS_BENCHMARK_VERSION} from 'rapidtriage sqlite-fts-benchmark' "
            "(not the 'rapidtriage benchmark' file-scan JSON)"
        )
    metrics = payload.get("metrics")
    summary = payload.get("summary")
    if not isinstance(metrics, Mapping) or not isinstance(summary, Mapping):
        raise LargeCaseReadinessError(f"benchmark is missing metrics/summary: {path}")
    record_count = int(metrics.get("record_count") or 0)
    return {
        "path": str(path),
        "profile_version": str(payload.get("profile_version")),
        "record_count": record_count,
        "scale_label": scale_label(record_count),
        "metrics": {
            "record_count": record_count,
            "expected_hit_count": int(metrics.get("expected_hit_count") or 0),
            "returned_hit_count": int(metrics.get("returned_hit_count") or 0),
            "result_window_count": int(metrics.get("result_window_count") or 0),
            "truncated_by_result_window": bool(metrics.get("truncated_by_result_window")),
            "query_p50_seconds": float(metrics.get("query_p50_seconds") or 0),
            "query_p95_seconds": float(metrics.get("query_p95_seconds") or 0),
            "ingest_seconds": float(metrics.get("ingest_seconds") or 0),
            "records_per_second": float(metrics.get("records_per_second") or 0),
            "database_size_bytes": int(metrics.get("database_size_bytes") or 0),
        },
        "expected_counts_match": bool(summary.get("expected_counts_match")),
        "proof_manifest_hash": str(payload.get("proof_manifest_hash") or ""),
        "query_plan_hash": str(((payload.get("query_plan_profile") or {}).get("plan_hash")) or ""),
        "commercial_grade_ready": bool(summary.get("commercial_grade_ready")),
    }
