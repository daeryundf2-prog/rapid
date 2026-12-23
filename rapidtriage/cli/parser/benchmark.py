"""Arguments of the benchmark and scale-check commands."""

from __future__ import annotations

import argparse
import textwrap

from ...core.benchmark import DEFAULT_BENCHMARK_FILE_COUNT, DEFAULT_BENCHMARK_KEYWORD
from ...core.run import SUPPORTED_RUN_MODES


def register_benchmark_commands(sub: argparse._SubParsersAction) -> None:
    """benchmark."""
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


def register_sqlite_commands(sub: argparse._SubParsersAction) -> None:
    """sqlite-wal-preview."""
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
