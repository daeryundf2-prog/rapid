"""Readiness checks, commercial blockers and next actions."""

from __future__ import annotations

from collections.abc import Mapping, Sequence


def build_large_case_checks(
    *,
    benchmarks: Sequence[Mapping[str, object]],
    case_db_profile: Mapping[str, object],
    max_query_p95_ms: float,
) -> list[dict[str, object]]:
    record_counts = [int(item["record_count"]) for item in benchmarks]
    benchmark_p95_failures = [
        item
        for item in benchmarks
        if float(((item.get("metrics") or {}).get("query_p95_seconds")) or 0) * 1000 > max_query_p95_ms
    ]
    return [
        readiness_check(
            "sqlite-fts-benchmark-attached",
            bool(benchmarks),
            "At least one deterministic SQLite FTS benchmark JSON is attached.",
        ),
        readiness_check(
            "sqlite-fts-100k-or-higher",
            any(count >= 100_000 for count in record_counts),
            "A 100k+ row benchmark is attached for Mac-local smoke scale.",
        ),
        readiness_check(
            "sqlite-fts-1m-or-higher",
            any(count >= 1_000_000 for count in record_counts),
            "A 1M+ row benchmark is attached before million-row usability claims.",
        ),
        readiness_check(
            "sqlite-fts-10m-or-higher",
            any(count >= 10_000_000 for count in record_counts),
            "A 10M+ row benchmark is attached before commercial large-case claims.",
        ),
        readiness_check(
            "benchmark-known-answer-counts-match",
            bool(benchmarks) and all(bool(item.get("expected_counts_match")) for item in benchmarks),
            "Each benchmark returned the seeded known-answer hit count.",
        ),
        readiness_check(
            "benchmark-query-p95-under-threshold",
            bool(benchmarks) and not benchmark_p95_failures,
            f"Each benchmark query p95 is <= {max_query_p95_ms:g} ms.",
            evidence=[str(item.get("path")) for item in benchmark_p95_failures],
        ),
        readiness_check(
            "case-db-attached",
            bool(case_db_profile.get("attached")),
            "A Case DB is attached so schema, indexes, and FTS tables can be profiled.",
        ),
        readiness_check(
            "case-db-has-fts-tables",
            bool(case_db_profile.get("fts_table_count")),
            "Case DB exposes FTS tables for documents/artifacts.",
            evidence=list(case_db_profile.get("fts_tables") or []),
        ),
        readiness_check(
            "case-db-hot-path-indexes-present",
            int(case_db_profile.get("index_count") or 0) > 0,
            "Case DB has non-SQLite hot-path indexes.",
        ),
        readiness_check(
            "case-db-search-diagnostics-ready",
            bool((case_db_profile.get("search_diagnostics") or {}).get("ready")),
            "Case DB search diagnostics include FTS row counts, MATCH counts, and query plans.",
            evidence=[
                str(((case_db_profile.get("search_diagnostics") or {}).get("profile_hash")) or ""),
            ],
        ),
        readiness_check(
            "case-db-cursor-diagnostics-ready",
            bool(
                ((case_db_profile.get("search_diagnostics") or {}).get("cursor_diagnostics") or {}).get("ready")
            ),
            "Case DB cursor diagnostics emit stable page-window hashes and next-offset evidence.",
            evidence=[
                str(
                    ((case_db_profile.get("search_diagnostics") or {}).get("cursor_diagnostics") or {}).get(
                        "profile_hash"
                    )
                    or ""
                ),
            ],
        ),
        readiness_check(
            "case-db-search-index-healthy",
            bool((case_db_profile.get("search_index_health") or {}).get("ready_for_large_case_search")),
            "Every Case DB search index is complete enough for no-hit/absence search claims.",
            evidence=[
                str(((case_db_profile.get("search_index_health") or {}).get("profile_hash")) or ""),
            ],
        ),
    ]


def readiness_check(
    check_id: str,
    passed: bool,
    description: str,
    *,
    evidence: Sequence[str] | None = None,
) -> dict[str, object]:
    return {
        "id": check_id,
        "passed": bool(passed),
        "description": description,
        "evidence": list(evidence or []),
    }


def large_case_commercial_blockers(record_counts: Sequence[int]) -> list[str]:
    blockers = [
        "attach-real-1tb-to-10tb-evidence-stress-log-with-memory-and-latency-profile",
        "attach-independent-validation-or-lab-reviewer-signoff-before-commercial-grade-claim",
        "attach-ui-browser-virtualization-evidence-for-massive-result-tables",
        "attach-cursor-api-regression-evidence-for-search-timeline-report-endpoints",
    ]
    if not any(count >= 1_000_000 for count in record_counts):
        blockers.insert(0, "attach-1m-record-sqlite-fts-benchmark-json")
    if not any(count >= 10_000_000 for count in record_counts):
        blockers.insert(0, "attach-10m-record-sqlite-fts-benchmark-json")
    return blockers


def large_case_next_actions(record_counts: Sequence[int], case_db_profile: Mapping[str, object]) -> list[str]:
    actions = []
    if not record_counts:
        actions.append("Run `rapidtriage sqlite-fts-benchmark --record-count 100000` and attach the JSON here.")
    if not any(count >= 1_000_000 for count in record_counts):
        actions.append("Run a 1M row SQLite FTS benchmark on the target Mac hardware.")
    if not any(count >= 10_000_000 for count in record_counts):
        actions.append("Run a 10M row SQLite FTS benchmark overnight before commercial large-case claims.")
    if not case_db_profile.get("attached"):
        actions.append("Attach a real Case DB with imported evidence to profile FTS/index/table counts.")
    elif not ((case_db_profile.get("search_diagnostics") or {}).get("ready")):
        actions.append("Regenerate the Case DB or investigate missing FTS query plans before large-case search claims.")
    elif not ((case_db_profile.get("search_index_health") or {}).get("ready_for_large_case_search")):
        actions.append("Run `rapidtriage case-db <db> --case-id <case> --rebuild-search-indexes` for unhealthy cases.")
    actions.append("Repeat this report after every indexing/search change and commit the JSON as validation evidence.")
    return actions
