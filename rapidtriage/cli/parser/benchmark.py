"""Arguments of the benchmark and scale-check commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.benchmark import DEFAULT_BENCHMARK_FILE_COUNT, DEFAULT_BENCHMARK_KEYWORD
from ...core.benchmark_fts import (
    SQLITE_FTS_DEFAULT_HIT_EVERY,
    SQLITE_FTS_DEFAULT_QUERY_ITERATIONS,
    SQLITE_FTS_DEFAULT_RECORD_COUNT,
)
from ...core.browser_stress import DEFAULT_BROWSER_STRESS_RECORD_COUNT
from ...core.large_case_readiness import DEFAULT_LARGE_CASE_P95_THRESHOLD_MS
from ...core.macos_live_smoke import (
    DEFAULT_MACOS_SMOKE_BENCHMARK_FILES,
    DEFAULT_MACOS_SMOKE_FTS_RECORDS,
)
from ...core.run import SUPPORTED_RUN_MODES


def register_benchmark_commands(sub: argparse._SubParsersAction) -> None:
    """benchmark, macos-live-smoke, columnar-*, stress-plan and browser-stress."""
    benchmark = sub.add_parser(
        "benchmark",
        help="Run a synthetic or existing-root performance benchmark",
        description="Run a synthetic or existing-root performance benchmark",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage benchmark --output-dir ./rapidtriage-benchmark
              rapidtriage benchmark --root /cases/mounted --output-dir ./bench-mounted --keyword password
            """
        ),
    )
    benchmark.add_argument("--root", help="Optional existing evidence root. If omitted, a synthetic case is generated.")
    benchmark.add_argument("--output-dir", required=True, help="Directory for benchmark outputs")
    benchmark.add_argument("--file-count", type=int, default=DEFAULT_BENCHMARK_FILE_COUNT, help="Synthetic file count")
    benchmark.add_argument("--keyword", default=DEFAULT_BENCHMARK_KEYWORD, help="Keyword to seed/search")
    benchmark.add_argument("--mode", choices=sorted(SUPPORTED_RUN_MODES), default="fraud", help="Run mode")
    benchmark.add_argument("--search-iterations", type=int, default=3, help="Repeated search samples for p50/p95")
    benchmark.add_argument("--overwrite", action="store_true", help="Allow writing into a non-empty benchmark output directory")
    benchmark.add_argument("--resume", action="store_true", help="Reuse valid benchmark run outputs when the input fingerprint is unchanged")
    benchmark.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    macos_live_smoke = sub.add_parser(
        "macos-live-smoke",
        help="Run redacted local macOS artifact, performance, and validation-tool smoke evidence",
        description=(
            "Run a safe macOS-local smoke pass: macOS collect-plan, redacted live artifact counts, "
            "small triage benchmark, SQLite FTS benchmark, and external validation tool availability."
        ),
    )
    macos_live_smoke.add_argument("--output-dir", required=True, help="Directory for macOS smoke JSON/Markdown and benchmark outputs")
    macos_live_smoke.add_argument("--root", default="/", help="macOS evidence root for collect-plan (default: /)")
    macos_live_smoke.add_argument("--home", help="User home to inspect for redacted live artifacts (default: current home)")
    macos_live_smoke.add_argument("--case-db", help="Optional RapidTriage Case DB to include in large-case readiness profiling")
    macos_live_smoke.add_argument("--benchmark-file-count", type=int, default=DEFAULT_MACOS_SMOKE_BENCHMARK_FILES, help="Synthetic triage benchmark file count")
    macos_live_smoke.add_argument("--fts-record-count", type=int, default=DEFAULT_MACOS_SMOKE_FTS_RECORDS, help="Synthetic SQLite FTS benchmark row count")
    macos_live_smoke.add_argument("--keyword", default=DEFAULT_BENCHMARK_KEYWORD, help="Keyword used in synthetic benchmark checks")
    macos_live_smoke.add_argument("--include-path-details", action="store_true", help="Include raw local paths in smoke output; default stores hashes only")
    macos_live_smoke.add_argument("--overwrite", action="store_true", help="Allow replacing smoke files under OUTPUT_DIR")
    macos_live_smoke.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    columnar_benchmark = sub.add_parser(
        "columnar-benchmark",
        help="Benchmark ArtifactRecordV1 JSONL and optional Parquet columnar storage",
        description="Write synthetic ArtifactRecordV1 rows to JSONL and, when optional dependencies exist, Parquet",
    )
    columnar_benchmark.add_argument("--output-dir", required=True, help="Directory for columnar benchmark outputs")
    columnar_benchmark.add_argument("--record-count", type=int, default=10_000, help="Synthetic ArtifactRecordV1 row count")
    columnar_benchmark.add_argument("--keyword", default="PowerShell", help="Keyword embedded in every tenth synthetic row")
    columnar_benchmark.add_argument("--query-iterations", type=int, default=3, help="Repeated JSONL keyword scan samples")
    columnar_benchmark.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    columnar_convert = sub.add_parser(
        "columnar-convert",
        help="Convert ArtifactRecordV1 JSONL into optional Parquet columnar storage",
        description="Convert worker-parse ArtifactRecordV1 JSONL into row-grouped Parquet when pyarrow is installed",
    )
    columnar_convert.add_argument("--input-jsonl", required=True, help="ArtifactRecordV1 JSONL file from worker-parse")
    columnar_convert.add_argument("--output-parquet", required=True, help="Destination Parquet file")
    columnar_convert.add_argument("--row-group-size", type=int, default=100_000, help="Parquet row group size")
    columnar_convert.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    stress_plan = sub.add_parser(
        "stress-plan",
        help="Write a repeatable 1TB-10TB stress-test plan without generating large data",
        description="Create a stress-test runbook with resource caps, checkpoints, failure thresholds, and evidence requirements",
    )
    stress_plan.add_argument("--output-dir", required=True, help="Directory for stress plan outputs")
    stress_plan.add_argument("--size-tb", type=int, action="append", help="Evidence size scenario in TB (repeatable; default 1/5/10)")
    stress_plan.add_argument("--expected-throughput-mb-s", type=float, default=80.0, help="Expected ingest throughput for wall-clock estimates")
    stress_plan.add_argument("--overwrite", action="store_true", help="Allow writing into a non-empty stress-plan output directory")
    stress_plan.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    browser_stress = sub.add_parser(
        "browser-stress",
        help="Run optional Playwright large-result browser stress checks against a running web UI",
        description="Run Playwright browser checks for large-result DOM windowing, row-filter bounds, console errors, and latency budgets",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            Examples:
              rapidtriage web --host 127.0.0.1 --port 8765
              rapidtriage browser-stress --base-url http://127.0.0.1:8765 --output-dir ./browser-qc --json
            """
        ),
    )
    browser_stress.add_argument("--base-url", default="http://127.0.0.1:8765", help="Running RapidTriage web UI base URL")
    browser_stress.add_argument("--output-dir", required=True, help="Directory for Playwright JSON/screenshot evidence")
    browser_stress.add_argument("--record-count", type=int, default=DEFAULT_BROWSER_STRESS_RECORD_COUNT, help="Synthetic record count requested from the large-result evidence endpoint")
    browser_stress.add_argument("--headed", action="store_true", help="Run Chromium headed instead of headless")
    browser_stress.add_argument("--require-playwright", action="store_true", help="Return non-zero if Playwright is unavailable")
    browser_stress.add_argument("--timeout-ms", type=int, default=30_000, help="Per-action Playwright timeout in milliseconds")
    browser_stress.add_argument("--json", action="store_true", help="Print machine-readable JSON")


def register_large_database_commands(sub: argparse._SubParsersAction) -> None:
    """sqlite-fts-benchmark, large-case-readiness and sqlite-wal-preview."""
    sqlite_fts_benchmark = sub.add_parser(
        "sqlite-fts-benchmark",
        help="Run a deterministic synthetic SQLite FTS benchmark",
        description="Generate a synthetic SQLite FTS corpus and measure ingest, query latency, query plan hashes, and scale evidence",
    )
    sqlite_fts_benchmark.add_argument("--output-dir", required=True, help="Directory for benchmark database, JSON, and Markdown outputs")
    sqlite_fts_benchmark.add_argument("--record-count", type=int, default=SQLITE_FTS_DEFAULT_RECORD_COUNT, help="Synthetic row count, e.g. 100000 or 1000000")
    sqlite_fts_benchmark.add_argument("--keyword", default=DEFAULT_BENCHMARK_KEYWORD, help="Seeded keyword to query")
    sqlite_fts_benchmark.add_argument("--query-iterations", type=int, default=SQLITE_FTS_DEFAULT_QUERY_ITERATIONS, help="Repeated query samples for p50/p95 latency")
    sqlite_fts_benchmark.add_argument("--hit-every", type=int, default=SQLITE_FTS_DEFAULT_HIT_EVERY, help="Seed the keyword every N rows")
    sqlite_fts_benchmark.add_argument("--overwrite", action="store_true", help="Allow writing into a non-empty benchmark output directory")
    sqlite_fts_benchmark.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    large_case_readiness = sub.add_parser(
        "large-case-readiness",
        help="Combine Case DB and SQLite FTS evidence into a large-case readiness report",
        description="Assess Mac-local large-case search/indexing evidence before claiming 1TB/10TB or commercial-scale readiness",
    )
    large_case_readiness.add_argument("--case-db", help="Optional RapidTriage Case DB to profile")
    large_case_readiness.add_argument("--benchmark", action="append", default=[], help="SQLite FTS benchmark JSON; repeat for 100k/1M/10M runs")
    large_case_readiness.add_argument("--keyword", default=DEFAULT_BENCHMARK_KEYWORD, help="Representative keyword for the search backend contract")
    large_case_readiness.add_argument(
        "--max-query-p95-ms",
        type=float,
        default=DEFAULT_LARGE_CASE_P95_THRESHOLD_MS,
        help="Maximum accepted SQLite FTS benchmark query p95 in milliseconds",
    )
    large_case_readiness.add_argument(
        "--memory-cap-bytes",
        type=int,
        default=0,
        help="Optional memory cap to record in the #72 large-case readiness matrix",
    )
    large_case_readiness.add_argument("--output", help="Optional JSON output path")
    large_case_readiness.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    sqlite_wal_preview = sub.add_parser(
        "sqlite-wal-preview",
        help="Preview SQLite WAL sidecar frames and page hashes for recovery planning",
        description="Detect matching -wal/-shm files, parse WAL frame headers, and record page hashes without reconstructing rows",
    )
    sqlite_wal_preview.add_argument("database", help="Path to SQLite database")
    sqlite_wal_preview.add_argument("--output-dir", required=True, help="Directory for WAL preview JSON and Markdown outputs")
    sqlite_wal_preview.add_argument("--max-frames", type=int, default=20, help="Maximum WAL frames to preview")
    sqlite_wal_preview.add_argument("--preferred-trusted-tool", help="Preferred trusted comparison command, e.g. sqlite_dissect or xsqlite")
    sqlite_wal_preview.add_argument("--trusted-tool-timeout-seconds", type=int, default=300, help="Timeout for optional trusted SQLite recovery tool execution")
    sqlite_wal_preview.add_argument("--json", action="store_true", help="Print machine-readable JSON")
