#!/usr/bin/env python3
"""Benchmark the files stage's near-duplicate text grouping: Python engine vs the Rust engine.

Writes seeded synthetic text corpora (tests/textdup_synthetic.py; nothing real) and times
``files.build_fuzzy_text_duplicate_groups`` on each engine (``RAPIDTRIAGE_TEXTDUP_ENGINE``). The
group rows of the engines must be byte-identical JSON and their budget accounting equal (the script
fails otherwise). CPU seconds are the process's (every Rust thread); wall seconds are elapsed time.

Shapes are ``COUNTxSIZE:FAMILIES`` (files x bytes per file : 1 or 5 text shapes), e.g. the study's
``200x4096:5`` (mixed shapes) and ``200x4096:1`` (one application's logs: every pair runs ratio()).

Usage: python scripts/textdup-benchmark.py [--shapes 200x4096:5,40x4096:1] [--engines python,rust]
       [--threads 1,0] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.core import files, textdup_engine
from tests.textdup_synthetic import corpus_candidates, write_corpus

ACCOUNTING_KEYS = (
    "compared_text_file_count", "ratio_pair_count", "ratio_char_count", "ratio_work_count",
    "char_budget_skipped_pair_count", "pair_work_skipped_pair_count", "run_work_skipped_pair_count",
    "budget_skipped_pair_count", "budget_exhausted", "truncated",
)


def parse_shape(text: str) -> tuple[int, int, int]:
    files_part, _, families = text.partition(":")
    count, _, size = files_part.partition("x")
    return int(count), int(size), int(families or 5)


def run_stage(candidates: list[files.FileCandidate], engine: str, threads: int) -> dict[str, object]:
    stats: dict[str, object] = {}
    previous = os.environ.get(textdup_engine.ENGINE_ENV)
    os.environ[textdup_engine.ENGINE_ENV] = engine
    original_threads = textdup_engine.textdup_threads
    if threads:
        textdup_engine.textdup_threads = lambda: threads
    try:
        cpu, wall = time.process_time(), time.perf_counter()
        groups = files.build_fuzzy_text_duplicate_groups(candidates, stats=stats)
        cpu, wall = time.process_time() - cpu, time.perf_counter() - wall
    finally:
        textdup_engine.textdup_threads = original_threads
        if previous is None:
            os.environ.pop(textdup_engine.ENGINE_ENV, None)
        else:
            os.environ[textdup_engine.ENGINE_ENV] = previous
    if stats.get("engine") != engine:
        raise SystemExit(f"requested {engine}, ran {stats.get('engine')} ({stats.get('engine_fallback_reason')})")
    return {
        "engine": engine,
        "threads": threads if engine == textdup_engine.RUST else 1,
        "cpu_seconds": round(cpu, 3),
        "wall_seconds": round(wall, 3),
        "groups": len(groups),
        "files_in_groups": sum(int(group["file_count"]) for group in groups),
        "rows_json": json.dumps(groups, sort_keys=True),
        **{key: stats[key] for key in ACCOUNTING_KEYS},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--shapes", default="200x4096:5,40x4096:1,30x32768:5")
    parser.add_argument("--engines", default="python,rust")
    parser.add_argument("--threads", default="1,0", help="Rust thread counts (0: the engine default, at most 8)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    engines = [engine.strip() for engine in args.engines.split(",") if engine.strip()]
    if textdup_engine.RUST in engines and textdup_engine.load_textdup_extension()[0] is None:
        print(f"rapid_textdup_native is not usable: {textdup_engine.load_textdup_extension()[1]}", file=sys.stderr)
        return 2
    report = []
    with tempfile.TemporaryDirectory(prefix="rapid-textdup-bench-") as tmp:
        for shape in args.shapes.split(","):
            count, size, families = parse_shape(shape)
            directory = Path(tmp) / f"f{families}-{size}-{count}"
            write_corpus(directory, count=count, size=size, families=families, seed=20261201 + size + families)
            candidates = corpus_candidates(directory)
            runs = []
            for engine in engines:
                thread_counts = [int(value) for value in args.threads.split(",")] if engine == textdup_engine.RUST else [0]
                runs.extend(run_stage(candidates, engine, threads) for threads in thread_counts)
            reference = runs[0]
            for run in runs[1:]:
                if run["rows_json"] != reference["rows_json"] or any(run[key] != reference[key] for key in ACCOUNTING_KEYS):
                    raise SystemExit(f"{shape}: {run['engine']} threads={run['threads']} differs from {reference['engine']}")
            entry = {"shape": shape, "files": count, "bytes_per_file": size, "families": families, "rows_identical": True, "runs": []}
            for run in runs:
                run.pop("rows_json")
                entry["runs"].append(run)
            report.append(entry)
            if not args.json:
                print(f"== {shape}: texts={reference['compared_text_file_count']} ratio pairs={reference['ratio_pair_count']} "
                      f"ratio chars={reference['ratio_char_count']:,} budget hit={reference['budget_exhausted']} "
                      f"groups={reference['groups']} files-in-groups={reference['files_in_groups']} rows byte-identical", flush=True)
                for run in entry["runs"]:
                    print(f"   {run['engine']:<6} threads={run['threads']:<2} cpu {run['cpu_seconds']:9.3f}s wall {run['wall_seconds']:9.3f}s", flush=True)
    if args.json:
        print(json.dumps({"budget": files.FUZZY_TEXT_RATIO_CHAR_BUDGET, "shapes": report}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
