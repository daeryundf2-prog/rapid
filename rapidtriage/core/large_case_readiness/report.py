"""The large-case readiness report."""

from __future__ import annotations

import datetime as dt
from collections.abc import Sequence
from pathlib import Path

from ..docs import write_result
from ..search_backend import build_search_backend_contract, stable_backend_sha256
from .benchmark_input import load_sqlite_fts_benchmark
from .case_db_profile import profile_case_db
from .checks import (
    build_large_case_checks,
    large_case_commercial_blockers,
    large_case_next_actions,
)
from .constants import (
    DEFAULT_LARGE_CASE_P95_THRESHOLD_MS,
    LARGE_CASE_READINESS_ITEM_NUMBERS,
    LARGE_CASE_READINESS_VERSION,
)
from .performance_matrix import build_large_scale_performance_matrix


def build_large_case_readiness_report(
    *,
    case_db_path: Path | None = None,
    benchmark_paths: Sequence[Path] | None = None,
    keyword: str = "needle",
    max_query_p95_ms: float = DEFAULT_LARGE_CASE_P95_THRESHOLD_MS,
    memory_cap_bytes: int = 0,
    output: Path | None = None,
) -> dict[str, object]:
    normalized_keyword = keyword.strip() or "needle"
    benchmarks = [
        load_sqlite_fts_benchmark(path.expanduser().resolve())
        for path in (benchmark_paths or [])
    ]
    case_db_profile = (
        profile_case_db(case_db_path.expanduser().resolve(), keyword=normalized_keyword)
        if case_db_path
        else {"attached": False}
    )
    checks = build_large_case_checks(
        benchmarks=benchmarks,
        case_db_profile=case_db_profile,
        max_query_p95_ms=max_query_p95_ms,
    )
    large_scale_matrix = build_large_scale_performance_matrix(
        benchmarks=benchmarks,
        case_db_profile=case_db_profile,
        checks=checks,
        max_query_p95_ms=max_query_p95_ms,
        memory_cap_bytes=memory_cap_bytes,
    )
    failed_checks = [check for check in checks if not check["passed"]]
    record_counts = [int(item["metrics"]["record_count"]) for item in benchmarks]
    search_contract = build_search_backend_contract(
        keywords=[normalized_keyword],
        limit=500,
        corpus_estimate={
            "benchmark_record_counts": record_counts,
            "case_db_total_rows": case_db_profile.get("total_profiled_rows", 0),
            "case_db_path": case_db_profile.get("path", ""),
        },
    )

    payload_without_hash: dict[str, object] = {
        "command": "large-case-readiness",
        "profile_version": LARGE_CASE_READINESS_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "item_numbers": list(LARGE_CASE_READINESS_ITEM_NUMBERS),
        "status": "internal-evidence-present" if not failed_checks else "needs-large-case-evidence",
        "commercial_grade_ready": False,
        "options": {
            "keyword": normalized_keyword,
            "max_query_p95_ms": float(max_query_p95_ms),
            "memory_cap_bytes": int(memory_cap_bytes or 0),
        },
        "summary": {
            "check_count": len(checks),
            "passed_check_count": len(checks) - len(failed_checks),
            "failed_check_count": len(failed_checks),
            "supported_backlog_items": list(LARGE_CASE_READINESS_ITEM_NUMBERS),
            "largest_benchmark_record_count": max(record_counts) if record_counts else 0,
            "benchmark_count": len(benchmarks),
            "case_db_attached": bool(case_db_profile.get("attached")),
            "case_db_search_diagnostics_ready": bool(
                (case_db_profile.get("search_diagnostics") or {}).get("ready")
            ),
            "case_db_search_index_healthy": bool(
                (case_db_profile.get("search_index_health") or {}).get("ready_for_large_case_search")
            ),
            "case_db_search_index_missing_rows": int(
                ((case_db_profile.get("search_index_health") or {}).get("summary") or {}).get("missing_index_rows")
                or 0
            ),
            "case_db_cursor_diagnostics_ready": bool(
                ((case_db_profile.get("search_diagnostics") or {}).get("cursor_diagnostics") or {}).get("ready")
            ),
            "case_db_cursor_pagination_proven_tables": int(
                (
                    (
                        ((case_db_profile.get("search_diagnostics") or {}).get("cursor_diagnostics") or {}).get(
                            "summary"
                        )
                        or {}
                    ).get("pagination_proven_table_count")
                )
                or 0
            ),
            "case_db_cursor_diagnostics_hash": str(
                ((case_db_profile.get("search_diagnostics") or {}).get("cursor_diagnostics") or {}).get(
                    "profile_hash"
                )
                or ""
            ),
            "commercial_blocker_count": len(large_case_commercial_blockers(record_counts)),
            "large_scale_item_count": large_scale_matrix["summary"]["item_count"],
            "large_scale_usable_count": large_scale_matrix["summary"]["usable_count"],
            "large_scale_validated_count": large_scale_matrix["summary"]["validated_count"],
            "large_scale_external_evidence_required_count": large_scale_matrix["summary"][
                "external_evidence_required_count"
            ],
            "large_scale_matrix_hash": large_scale_matrix["matrix_hash"],
        },
        "checks": checks,
        "large_scale_performance_matrix": large_scale_matrix,
        "benchmarks": benchmarks,
        "case_db_profile": case_db_profile,
        "search_backend_contract": search_contract,
        "commercial_grade_blockers": large_case_commercial_blockers(record_counts),
        "mac_first_next_actions": large_case_next_actions(record_counts, case_db_profile),
    }
    payload = dict(payload_without_hash)
    payload["manifest_hash"] = stable_backend_sha256(payload_without_hash)
    if output is not None:
        write_result(payload, output.expanduser().resolve())
    return payload
