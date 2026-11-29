#!/usr/bin/env python3
"""Benchmark the memory residue scan: Python engine vs the Rust engine at several thread counts.

Builds synthetic residue sources (tests/memscan_synthetic.py; nothing real) of each size in a
temporary folder — a pagefile.sys of raw pages and a hiberfil.sys whose compression sets
(stored, plain LZ77, XPRESS Huffman) decompress to that size — and times one residue pass with the
three analyses a run feeds (memory carve, SQLCipher probe, key-store residency), per source and
engine. Every engine's results must equal the Python engine's (the script fails otherwise).

Usage: python scripts/memscan-benchmark.py [--sizes 64,512] [--threads 1,8] [--repeat 1] [--json]
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.core import memscan
from rapidtriage.core.kakaotalk import (
    DEFAULT_MEMORY_SQLCIPHER_KEY_RESIDUE_LIMIT,
    DEFAULT_MEMORY_SQLITE_MAX_CARVE_BYTES,
    DEFAULT_MEMORY_SQLITE_MAX_HITS,
    ResidueCarveAnalysis,
    ResidueKeyStoreAnalysis,
    ResidueProbeAnalysis,
    find_kakaotalk_key_store_files,
)
from rapidtriage.core.kakaotalk_residue_memory import run_residue_pass
from tests import memscan_synthetic

MIB = 1024 * 1024


def analyses(root: Path) -> list[object]:
    """The residue analyses of a run (rapidtriage.artifacts.kakaotalk_memory)."""
    return [
        ResidueCarveAnalysis(
            carve_dir=None,
            max_hits=DEFAULT_MEMORY_SQLITE_MAX_HITS,
            max_carve_bytes=DEFAULT_MEMORY_SQLITE_MAX_CARVE_BYTES,
            include_row_preview=False,
            max_rows_per_table=0,
            max_message_residues=1000,
            include_message_preview=True,
            write_carves=False,
        ),
        ResidueProbeAnalysis(max_messages=1, include_message_preview=False, key_limit=DEFAULT_MEMORY_SQLCIPHER_KEY_RESIDUE_LIMIT),
        ResidueKeyStoreAnalysis(find_kakaotalk_key_store_files(root)),
    ]


def results(passes: list[object]) -> object:
    carve, probe, key_store = passes
    return (
        carve.result(),  # type: ignore[attr-defined]
        probe.result(collect_keys=True, max_keys=DEFAULT_MEMORY_SQLCIPHER_KEY_RESIDUE_LIMIT, known_digests=set()),  # type: ignore[attr-defined]
        key_store.result(),  # type: ignore[attr-defined]
    )


def timed_pass(root: Path, source: Path, engine: memscan.MemscanEngine) -> tuple[float, object]:
    passes = analyses(root)
    started = time.perf_counter()
    run_residue_pass([source], passes, engine=engine)  # type: ignore[arg-type]
    return time.perf_counter() - started, results(passes)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", default="64", help="MiB per source, comma-separated (default 64)")
    parser.add_argument("--threads", default="1,8", help="Rust engine threads, comma-separated (default 1,8)")
    parser.add_argument("--repeat", type=int, default=1, help="best of N per measurement")
    parser.add_argument("--hits-per-mib", type=int, default=4, help="planted needle sets per MiB")
    parser.add_argument("--skip-python", action="store_true", help="time only the Rust engine (no equality check)")
    parser.add_argument("--keep-dir", type=Path, help="build the sources under this folder and keep them")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    module, problem = memscan.load_memscan_extension()
    if module is None:
        print(f"rapid_memscan_native is not usable: {problem}", file=sys.stderr)
        return 1
    sizes = [int(value) for value in args.sizes.split(",")]
    thread_counts = [int(value) for value in args.threads.split(",")]
    rows: list[dict[str, object]] = []
    ok = True
    for size in sizes:
        with tempfile.TemporaryDirectory(prefix="rapid-memscan-bench-") as tmp:
            root = args.keep_dir / f"{size}mib-{args.hits_per_mib}hits" if args.keep_dir else Path(tmp)
            memscan_synthetic.write_case(
                root, size, pagefile_bytes=size * MIB, hiberfil_pages=size * MIB // memscan_synthetic.PAGE, hits_per_mib=args.hits_per_mib
            )
            for name in ("pagefile.sys", "hiberfil.sys"):
                source = root / name
                engines: list[tuple[str, int, memscan.MemscanEngine]] = [
                    ("rust", threads, memscan.MemscanEngine(memscan.RUST, memscan.RUST, module=module, threads=threads))
                    for threads in thread_counts
                ]
                if not args.skip_python:
                    engines.insert(0, ("python", 1, memscan.python_engine()))
                reference: object = None
                for label, threads, engine in engines:
                    best = float("inf")
                    for _ in range(max(1, args.repeat)):
                        seconds, found = timed_pass(root, source, engine)
                        best = min(best, seconds)
                    if reference is None and label == "python":
                        reference = found
                    same = None if reference is None else found == reference
                    ok = ok and same is not False
                    rows.append(
                        {
                            "source": name,
                            "mib": size,
                            "file_bytes": source.stat().st_size,
                            "engine": label,
                            "threads": threads,
                            "seconds": round(best, 3),
                            "mib_per_second": round(size / best, 1),
                            "same_as_python": same,
                        }
                    )
                    if not args.json:
                        print(
                            f"{name:13} {size:5} MiB  {label:6} threads={threads}  {best:8.3f} s  "
                            f"{size / best:8.1f} MiB/s  same_as_python={same}",
                            flush=True,
                        )
    if args.json:
        print(json.dumps({"ok": ok, "python": sys.executable, "rows": rows}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
