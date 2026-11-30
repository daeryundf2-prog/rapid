"""Time the run's shared listing, head and hash stage on one disposable synthetic tree.

    python tools/perf/bench_collect.py --files 100000 --threads 8
    python tools/perf/bench_collect.py --full-run --baseline-checkout PATH_TO_ORIGINAL

Each pass sees the same files, paths and metadata. The legacy pass takes the
original run snapshot and opens each regular file for its head and (for small
files) once again for its digests. Indexed passes consume the production
collection index. The digest covers every result in provider traversal order.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from time import perf_counter, time_ns
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from rapidtriage.core import files, hash_cache


def make_sparse(path: Path) -> None:
    with path.open("xb") as stream:
        if os.name == "nt":
            # NTFS requires the sparse attribute before setting a logical EOF.
            import ctypes
            import msvcrt
            from ctypes import wintypes

            returned = wintypes.DWORD()
            ioctl = ctypes.WinDLL("kernel32", use_last_error=True).DeviceIoControl
            if not ioctl(wintypes.HANDLE(msvcrt.get_osfhandle(stream.fileno())),
                         0x900C4, None, 0, None, 0, ctypes.byref(returned), None):
                raise ctypes.WinError(ctypes.get_last_error())
        stream.truncate(2 * 1024**3 + 17)


@contextmanager
def synthetic_tree(parent: Path, count: int, *, full_run: bool = False, in_scope: bool = False):
    with tempfile.TemporaryDirectory(prefix=".collect-", suffix=".noindex", dir=parent) as work:
        root = Path(work) / "tree"
        root.mkdir()
        population = root / "Users" / "sample" if in_scope else root
        population.mkdir(parents=True, exist_ok=True)
        extension = "" if full_run else ".jpg"
        for start in range(0, count, 250):
            directory = population / f"group-{start // 250:05d}"
            directory.mkdir()
            for index in range(start, min(start + 250, count)):
                payload = index.to_bytes(8, "little") * 32
                (directory / f"sample-{index:06d}{extension}").write_bytes(payload)
        deep = population.joinpath(*("nested" for _ in range(16)))
        deep.mkdir(parents=True)
        (deep / ("e\u0301" * 55 + ".txt")).write_bytes(b"")
        make_sparse(population / "sparse.bin")
        if full_run:
            docs = root / "Users" / "sample" / "Documents"
            docs.mkdir(parents=True)
            for name in ("invoice.txt", "duplicate.txt"):
                (docs / name).write_text("synthetic invoice", encoding="utf-8")
        blocked = population / "unreadable"
        blocked.mkdir()
        (blocked / "sample.jpg").write_bytes(b"unreadable fixture")
        (population / "rapidtriage-run-pruned").mkdir()
        (population / "rapidtriage-run-pruned" / "sample.jpg").write_bytes(b"excluded")
        if in_scope:
            # Keep the inventory's source atime fields reproducible on relatime mounts.
            future_ns = time_ns() + 366 * 86400 * 10**9
            for path in population.rglob("*"):
                if path.is_file():
                    os.utime(path, ns=(future_ns, path.stat().st_mtime_ns))
        loop = deep / "loop"
        try:
            loop.symlink_to(population, target_is_directory=True)
        except OSError as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                raise
            print(f"symlink fixture unavailable: {exc}", file=sys.stderr)
        try:
            blocked.chmod(0)
            yield root
        finally:
            blocked.chmod(0o700)


def digest_stage(root: Path, engine: str, threads: int) -> dict:
    from rapidtriage.core import collect_engine, collection_index

    digest = hashlib.sha256()
    file_count = 0
    hashed_count = 0
    with patch.dict(os.environ, {
        "RAPIDTRIAGE_COLLECTION_INDEX": "0" if engine == "legacy" else "1",
        "RAPIDTRIAGE_COLLECT_ENGINE": engine,
        "RAPIDTRIAGE_COLLECT_THREADS": str(threads),
    }):
        if engine == "rust" and collect_engine.selected_module() is None:
            raise RuntimeError("Rust collection engine unavailable")
        start = perf_counter()
        if engine == "legacy":
            files.enable_evidence_path_cache()
        else:
            files.enable_evidence_path_cache(root)
        try:
            for path in files.iter_evidence_paths(root):
                relative = os.fsencode(path.relative_to(root))
                digest.update(len(relative).to_bytes(4, "little"))
                digest.update(relative)
                info = path.stat()
                digest.update(f"|{info.st_mode}|{info.st_size}|{info.st_mtime_ns}|".encode())
                if not stat.S_ISREG(info.st_mode):
                    continue
                file_count += 1
                if engine == "legacy":
                    with path.open("rb") as stream:
                        head = stream.read(4096)
                else:
                    head = collection_index.read_head(path, 4096)
                digest.update(len(head).to_bytes(2, "little"))
                digest.update(head)
                if path.suffix.lower() == ".jpg":
                    if engine == "legacy":
                        hashes = hash_cache.compute_hashes_fresh(path)
                    else:
                        hashes = collection_index.indexed_hashes(path, info)
                        if hashes is None:
                            raise AssertionError(f"expected planned image hash for {relative!r}")
                    for algorithm in ("md5", "sha1", "sha256"):
                        digest.update(bytes.fromhex(hashes[algorithm]))
                    hashed_count += 1
        finally:
            files.disable_evidence_path_cache()
        elapsed = perf_counter() - start
    return {"engine": engine, "wall_s": round(elapsed, 4), "files": file_count,
            "triple_hashes": hashed_count, "ordered_digest": digest.hexdigest()}


def original_run(checkout: Path, root: Path, output: Path) -> dict:
    hashes_path = root.parent / "original-output-hashes.json"
    worker = """
import json, runpy, sys
from pathlib import Path
from rapidtriage.core import run
assert Path(run.__file__).resolve().is_relative_to(Path.cwd() / "rapidtriage")
case = runpy.run_path(sys.argv[1])["run_case"]
hashes = case(Path(sys.argv[2]), Path(sys.argv[3]), "original", "seizure", cross_revision=True)
Path(sys.argv[4]).write_text(json.dumps(hashes), encoding="utf-8")
"""
    subprocess.run(
        [sys.executable, "-B", "-c", worker, str(ROOT / "tests/test_collect_parity.py"),
         str(root), str(output), str(hashes_path)],
        cwd=checkout, check=True,
        env={**os.environ, **dict.fromkeys(("TEMP", "TMP", "TMPDIR"), str(root.parent))},
    )
    return json.loads(hashes_path.read_bytes())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=100_000)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--engines", nargs="+", choices=("legacy", "python", "rust"),
                        default=["legacy", "python", "rust"])
    parser.add_argument("--full-run", action="store_true",
                        help="compare all output files of seizure runs with 100k inert files outside Users")
    parser.add_argument("--baseline-checkout", type=Path,
                        help="run the legacy full pass with the original checkout's own Python package")
    parser.add_argument("--in-scope", action="store_true",
                        help="put every synthetic file under Users for whole-inventory seizure parity")
    args = parser.parse_args()
    if args.in_scope and not args.full_run:
        parser.error("--in-scope requires --full-run")
    if args.baseline_checkout and not args.full_run:
        parser.error("--baseline-checkout requires --full-run")
    if args.files <= 0 or args.threads <= 0:
        parser.error("--files and --threads must be positive")
    reference = None
    work = ROOT / "output"
    work.mkdir(exist_ok=True)
    with synthetic_tree(work, args.files, full_run=args.full_run, in_scope=args.in_scope) as root, patch.object(tempfile, "tempdir", str(work)):
        if args.full_run:
            from tests.test_collect_parity import run_case

            output = root.parent / "run"
            for engine in args.engines:
                start = perf_counter()
                with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECT_THREADS": str(args.threads)}):
                    if args.baseline_checkout and engine == "legacy":
                        hashes = original_run(args.baseline_checkout, root, output)
                    else:
                        hashes = run_case(root, output, engine, mode="seizure",
                                          cross_revision=bool(args.baseline_checkout))
                elapsed = perf_counter() - start
                db_path = output / "rapidtriage-case.db"
                with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
                    counts = {table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                              for table in ("file_record", "artifact", "event")}
                    if args.in_scope:
                        found = 0
                        for (path_text,) in db.execute("SELECT path FROM file_record ORDER BY path"):
                            path = Path(path_text)
                            if path.name.startswith("sample-"):
                                expected = root / "Users" / "sample" / f"group-{found // 250:05d}" / f"sample-{found:06d}"
                                if path != expected:
                                    raise AssertionError(f"expected {expected}, found {path}")
                                found += 1
                        if found != args.files:
                            raise AssertionError(f"expected {args.files} generated files in the case DB, found {found}")
                output_bytes = sum(path.stat().st_size for path in output.rglob("*") if path.is_file())
                print(json.dumps({"engine": engine, "wall_s": round(elapsed, 4),
                                  "outputs": len(hashes), "output_bytes": output_bytes,
                                  "generated_files": args.files, "population_in_scope": args.in_scope,
                                  "case_db_rows": counts}), flush=True)
                if reference is not None and hashes != reference:
                    mismatches = sorted(key for key in reference.keys() | hashes.keys()
                                        if reference.get(key) != hashes.get(key))
                    raise AssertionError(f"run outputs differ: {mismatches}")
                reference = hashes
                shutil.rmtree(output)
            return 0
        # A privileged account can enter the mode-000 directory. The normal
        # file population also includes one zero-length file and the sparse file.
        expected_hashes = args.files + int(os.access(root / "unreadable" / "sample.jpg", os.R_OK))
        for engine in args.engines:
            result = digest_stage(root, engine, args.threads)
            print(json.dumps(result), flush=True)
            if (result["triple_hashes"], result["files"]) != (expected_hashes, expected_hashes + 2):
                raise AssertionError("incorrect regular file or planned hash count")
            if reference is not None and result["ordered_digest"] != reference:
                raise AssertionError("ordered listing, heads or digests differ")
            reference = result["ordered_digest"]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
