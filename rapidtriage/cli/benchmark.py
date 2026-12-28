"""Benchmark, E01 image and SQLite WAL subcommand handlers."""

from __future__ import annotations

import argparse
import sys

from ..core.benchmark import BenchmarkError, run_benchmark
from ..core.e01_hash import E01StreamingHashError, run_e01_streaming_hash
from ..core.run import RunModeError
from ..core.search import SearchError
from ..core.sqlite_wal import SqliteWalPreviewError, build_sqlite_wal_preview
from .helpers import optional_path, print_json, resolved_path


def handle_benchmark(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            payload = run_benchmark(
                root=optional_path(args.root),
                output_dir=resolved_path(args.output_dir),
                file_count=args.file_count,
                keyword=args.keyword,
                mode=args.mode,
                search_iterations=args.search_iterations,
                overwrite=args.overwrite,
                resume=args.resume,
            )
        except (BenchmarkError, SearchError, RunModeError, OSError, ValueError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            metrics = payload["metrics"]
            print(f"Saved benchmark JSON: {payload['outputs']['json']}")
            print(f"Saved benchmark report: {payload['outputs']['markdown']}")
            print(
                "Ingest: "
                f"{metrics['ingest_seconds']}s  Search p50: {metrics['search_p50_seconds']}s  "
                f"Search p95: {metrics['search_p95_seconds']}s"
            )
        return 0



def handle_e01_hash(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            payload = run_e01_streaming_hash(
                source_path=resolved_path(args.source),
                output_dir=resolved_path(args.output_dir),
                algorithms=tuple(args.algorithm or ["sha256", "sha1", "md5"]),
                chunk_size=args.chunk_size,
                checkpoint_interval_bytes=args.checkpoint_interval_bytes,
                overwrite=args.overwrite,
            )
        except (E01StreamingHashError, OSError, ValueError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"Saved E01 hash JSON: {payload['outputs']['json']}")
            print(f"Saved E01 hash report: {payload['outputs']['markdown']}")
            print(f"SHA256: {payload['digests'].get('sha256', '')}")
        check = payload["media"].get("stored_hash_check")
        if check and (check["status"] != "matched" or not args.json):
            # WHY: format: standard output may be JSON that a program reads.
            print(check["message_ko"], file=sys.stderr if args.json else sys.stdout)
        return 0



def handle_sqlite_wal_preview(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            payload = build_sqlite_wal_preview(
                database_path=resolved_path(args.database),
                output_dir=resolved_path(args.output_dir),
                max_frames=args.max_frames,
                preferred_trusted_tool=args.preferred_trusted_tool,
                trusted_tool_timeout_seconds=args.trusted_tool_timeout_seconds,
            )
        except (SqliteWalPreviewError, OSError, ValueError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"Saved SQLite WAL preview JSON: {payload['outputs']['json']}")
            print(f"Saved SQLite WAL preview report: {payload['outputs']['markdown']}")
            print(f"WAL status: {payload['wal']['status']}")
        return 0



__all__ = ["HANDLERS"]


HANDLERS = {
    "benchmark": handle_benchmark,
    "e01-hash": handle_e01_hash,
    "sqlite-wal-preview": handle_sqlite_wal_preview,
}
