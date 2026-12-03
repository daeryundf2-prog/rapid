"""Time production sorts, full-scan filters and concurrent 200-row pages on synthetic JSONL.

Run from a development checkout after building the rapidcore extension:
    python tools/perf/bench_viewer_scan.py --reps 3
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from math import ceil
from pathlib import Path
from threading import Event
from unittest.mock import patch

import make_corpus

from rapidtriage.api.app import artifact_filter
from rapidtriage.api.app.artifact_sort import build_sort_index
from rapidtriage.api.app.jsonl_records import payload_profiles
from rapidtriage.api.app.pagination import paginate_artifact_output
from rapidtriage.api.app.row_conditions import parse_row_conditions
from rapidtriage.api.app.viewer_scan import native_scanner
from rapidtriage.core.artifacts import run_artifact_collection

CASES = {
    "eventlog": (100_000, ["timestamp", "details.record_id", "details.channel"]),
    "windows-filesystem": (21_000, ["timestamp", "details.usn", "details.record_number", "details.file_path"]),
}
# Replace every 997th physical line, including shapes that need the Python reader.
EDGES = (
    b'{"details":{"timestamp":"2024-02-30T00:00:00Z"}}',
    b'{"details":{"timestamp":"2024-03-05T09:10:11.1234567+09:00"}}',
    b'{"details":{"record_id":"0x1F"}}', b'{"details":{"record_id":" 42 "}}',
    b'{"details":{"record_id":NaN}}', b'{"details":"x"}', b'{broken', b'', b'[]',
)
ENGINE = "RAPIDTRIAGE_VIEWER_SCAN_ENGINE"


def corpus(directory, kind, count):
    tree = directory / "tree"
    tree.mkdir(exist_ok=True)
    if kind == "eventlog":
        make_corpus.write_evtx(make_corpus.output_path(tree, "Windows/System32/winevt/Logs/Application.evtx"), 1000)
    else:
        make_corpus.write_ntfs(tree, 256, 1024)
    pilot = directory / f"pilot-{kind}.jsonl"
    # Keep the source rows identical for both timed engines.
    with patch.dict(os.environ, {"RAPIDTRIAGE_EVTX_ENGINE": "python", "RAPIDTRIAGE_NTFS_ENGINE": "python"}):
        head = run_artifact_collection(tree, kind=kind, records_path=pilot, preview_limit=0)
    source = pilot.read_bytes().splitlines()
    if head["record_count"] < 1000:
        raise RuntimeError(f"Synthetic {kind} collection produced only {head['record_count']} records")
    records = directory / f"{kind}.jsonl"
    with records.open("wb") as stream:
        for i in range(count):
            if (i + 1) % 997 == 0:
                line = EDGES[((i + 1) // 997 - 1) % len(EDGES)]
            else:
                row = json.loads(source[i % len(source)])
                details = row["details"]
                moment = make_corpus.EPOCH + timedelta(seconds=i * 7919 % count, microseconds=i * 31 % 1_000_000)
                for name in ("timestamp", "modified_at", "created_at"):
                    if isinstance(details.get(name), str):
                        details[name] = moment.isoformat()
                if "timestamp_100ns" in details:
                    details["timestamp_100ns"] = moment.strftime("%Y-%m-%dT%H:%M:%S.%f") + f"{i % 10}Z"
                for name in ("record_id", "record_number"):
                    if isinstance(details.get(name), str):
                        details[name] = str(i + 1)
                line = json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode()
            stream.write(line + b"\n")
    head.update(records_path=str(records), records_file=records.name, record_count=count)
    return records, head


def build(records, profiles, key, engine):
    with patch.dict(os.environ, {ENGINE: engine}):
        index = build_sort_index(records, key, profiles)
    if index.engine != engine:
        raise RuntimeError(f"Requested {engine}, got {index.engine}")
    return index


def timed_pair(action, verify, reps):
    samples = {"python": [], "rust": []}
    for rep in range(reps):
        results = {}
        for engine in (("python", "rust") if rep % 2 == 0 else ("rust", "python")):
            cpu, wall = time.process_time(), time.perf_counter()
            results[engine] = action(engine)
            samples[engine].append((time.process_time() - cpu, time.perf_counter() - wall))
        verify(results["python"], results["rust"])
    return samples


def timed_sorts(records, profiles, key, reps):
    def verify(reference, native):
        for attr in ("ascending", "descending", "offsets", "invalid"):
            if getattr(reference, attr).tobytes() != getattr(native, attr).tobytes():
                raise AssertionError(f"{key} differs in {attr}")
        if (reference.size, reference.mtime_ns) != (native.size, native.mtime_ns):
            raise AssertionError(f"{key} file metadata differs")

    samples = timed_pair(lambda engine: build(records, profiles, key, engine), verify, reps)
    return {"key": key, "cpu_wall_s": samples}


def timed_filter(records, head, name, options, reps):
    def scan(engine):
        # An isolated empty cache forces every measured page to scan its kind.
        with patch.dict(os.environ, {ENGINE: engine}), patch.dict(artifact_filter._KIND_MATCHES, clear=True):
            page = artifact_filter.filter_artifact_page(
                head, payload_path=records.with_suffix(".json"), match_cache_key=(name,),
                offset=0, limit=200, **options,
            )
            index = next(iter(artifact_filter._KIND_MATCHES.values()))
            if index is None or index.engine != engine:
                raise RuntimeError(f"{name} did not build a {engine} match index")
        return index, page

    counts = {}

    def verify(reference, native):
        left, page = reference
        right, other_page = native
        if page != other_page or left.scanned != right.scanned:
            raise AssertionError(f"{name} page or scan count differs")
        for attr in ("offsets", "records", "ordinals"):
            if getattr(left, attr).tobytes() != getattr(right, attr).tobytes():
                raise AssertionError(f"{name} differs in {attr}")
        counts.update(matched=len(left.records), scanned=left.scanned)

    samples = timed_pair(scan, verify, reps)
    return {"filter": name, **counts, "cpu_wall_s": samples}


def latency(records, head, profiles, engine, reps):
    samples = []
    builds = []

    def read_page():
        start = time.perf_counter()
        page = paginate_artifact_output(head, payload_path=records.with_suffix(".json"), offset=0, limit=200)
        if len(page["artifacts"]) != 200:
            raise AssertionError("Expected a full first page")
        samples.append((time.perf_counter() - start) * 1000)

    if engine == "idle":
        for _ in range(20 * reps):
            read_page()
    else:
        def background():
            start = time.perf_counter()
            started.set()
            build(records, profiles, "timestamp", engine)
            return time.perf_counter() - start

        with ThreadPoolExecutor(max_workers=1) as pool:
            for _ in range(reps):
                started = Event()
                task = pool.submit(background)
                started.wait()
                while not task.done():
                    read_page()
                builds.append(task.result())
    samples.sort()
    if not samples:
        raise RuntimeError(f"No page overlapped the {engine} build")
    return {
        "engine": engine, "pages": len(samples), "p50_ms": statistics.median(samples),
        "p95_ms": samples[ceil(.95 * len(samples)) - 1], "max_ms": samples[-1], "build_s": builds,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reps", type=int, default=3)
    args = parser.parse_args()
    if args.reps < 1:
        parser.error("--reps must be positive")
    with patch.dict(os.environ, {ENGINE: "rust"}):
        if not hasattr(native_scanner(), "FilterScan"):
            parser.error("build rapidcore_native from this checkout before measuring both engines")
    # Boundary lines intentionally generate parse warnings on both paths.
    logging.getLogger("rapidtriage.api.app.jsonl_records").setLevel(logging.ERROR)
    logging.getLogger("rapidtriage.api.app.artifact_sort").setLevel(logging.ERROR)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
        for kind, (count, keys) in CASES.items():
            records, head = corpus(Path(temp), kind, count)
            profiles = payload_profiles(head)
            print(json.dumps({"kind": kind, "lines": count, "bytes": records.stat().st_size}), flush=True)
            for key in keys:
                print(json.dumps(timed_sorts(records, profiles, key, args.reps)), flush=True)
            if kind == "eventlog":
                predicate = parse_row_conditions(time_from="2024-01-01", offhours=True).predicate("artifacts")
                for name, options in (
                    ("path-miss", {"path_contains": "no-such-path-fragment"}),
                    ("time-from+offhours", {"path_contains": None, "row_filter": predicate}),
                ):
                    print(json.dumps(timed_filter(records, head, name, options, args.reps)), flush=True)
                for engine in ("idle", "python", "rust"):
                    print(json.dumps(latency(records, head, profiles, engine, args.reps)), flush=True)


if __name__ == "__main__":
    main()
