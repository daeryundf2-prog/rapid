"""Times one read-only run and repeated searches over a real or synthetic case."""

from __future__ import annotations

import datetime as dt
import os
import platform
import statistics
import time
import tracemalloc
from collections.abc import Mapping
from pathlib import Path

from .docs import write_result
from .run import run_triage_mode
from .search import run_unified_search, stable_search_sha256

DEFAULT_BENCHMARK_FILE_COUNT = 100
DEFAULT_BENCHMARK_KEYWORD = "password"


class BenchmarkError(ValueError):
    """Raised when a benchmark cannot be executed safely."""


def _measure_searches(
    run_output_dir: Path, keyword: str, *, iterations: int
) -> tuple[dict[str, object], list[float], int, bool]:
    """The last search payload, each timed latency, the traced peak memory and whether every pass matched alike."""
    # Search memory is measured on one traced warm-up pass; the timed
    # iterations below run untraced so tracemalloc bookkeeping does not
    # inflate latency (it multiplies allocation-heavy runtime by ~5x).
    tracemalloc.start()
    search_payload: dict[str, object] = run_unified_search(
        run_output_dir, [keyword], include_ocr=False, limit=50
    )
    _, search_peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    search_latencies = []
    match_hashes = {stable_search_sha256(search_payload.get("matches", []))}
    for _ in range(iterations):
        started = time.perf_counter()
        search_payload = run_unified_search(run_output_dir, [keyword], include_ocr=False, limit=50)
        search_latencies.append(time.perf_counter() - started)
        match_hashes.add(stable_search_sha256(search_payload.get("matches", [])))
    return search_payload, search_latencies, search_peak_memory, len(match_hashes) == 1


def _measure_run(
    evidence_root: Path, run_output_dir: Path, *, mode: str, overwrite: bool, resume: bool
) -> tuple[dict[str, object], float, int]:
    """``(run payload, wall seconds, peak traced bytes)`` of one read-only run."""
    tracemalloc.start()
    run_started = time.perf_counter()
    run_payload = run_triage_mode(
        evidence_root,
        mode=mode,
        output_dir=run_output_dir,
        read_only=True,
        overwrite=overwrite,
        resume=resume,
    )
    ingest_seconds = time.perf_counter() - run_started
    _, peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return run_payload, ingest_seconds, peak_memory


def _summary_count(payload: Mapping[str, object], key: str) -> object:
    summary = payload.get("summary")
    return summary.get(key, 0) if isinstance(summary, Mapping) else 0


def run_benchmark(
    *,
    output_dir: Path,
    root: Path | None = None,
    file_count: int = DEFAULT_BENCHMARK_FILE_COUNT,
    keyword: str = DEFAULT_BENCHMARK_KEYWORD,
    mode: str = "fraud",
    search_iterations: int = 3,
    overwrite: bool = False,
    resume: bool = False,
) -> dict[str, object]:
    output_dir = output_dir.expanduser().resolve()
    if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
        raise BenchmarkError(f"benchmark output directory is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    evidence_root = root.expanduser().resolve() if root is not None else output_dir / "synthetic-evidence"
    if root is None:
        build_synthetic_benchmark_case(evidence_root, file_count=file_count, keyword=keyword, overwrite=overwrite)
    elif not evidence_root.is_dir():
        raise BenchmarkError(f"benchmark root is not a directory: {evidence_root}")

    run_output_dir = output_dir / "run-output"
    run_payload, ingest_seconds, peak_memory = _measure_run(
        evidence_root, run_output_dir, mode=mode, overwrite=overwrite, resume=resume
    )

    search_payload, search_latencies, search_peak_memory, search_deterministic = _measure_searches(
        run_output_dir, keyword, iterations=max(1, search_iterations)
    )

    # WHY: the CLI always passes --file-count (default 100), so with --root it says nothing about the evidence;
    # the throughput and stress guidance must use the files actually under the evidence root.
    evidence_file_count = file_count if root is None else count_evidence_files(evidence_root)
    json_path = output_dir / "rapidtriage-benchmark.json"
    markdown_path = output_dir / "rapidtriage-benchmark.md"
    db_sizes = collect_output_sizes(run_output_dir)
    payload: dict[str, object] = {
        "command": "benchmark",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(evidence_root),
        "output_dir": str(output_dir),
        "run_output_dir": str(run_output_dir),
        "options": {
            "file_count": file_count,
            "keyword": keyword,
            "mode": mode,
            "search_iterations": max(1, search_iterations),
            "synthetic": root is None,
            "resume": resume,
        },
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "python_implementation": platform.python_implementation(),
            "python_version": platform.python_version(),
        },
        "metrics": {
            "ingest_seconds": round(ingest_seconds, 6),
            "memory_peak_bytes": peak_memory,
            "search_memory_peak_bytes": search_peak_memory,
            "search_deterministic": search_deterministic,
            "search_p50_seconds": round(statistics.median(search_latencies), 6),
            "search_p95_seconds": round(percentile(search_latencies, 95), 6),
            "search_latency_samples_seconds": [round(value, 6) for value in search_latencies],
            "run_output_size_bytes": sum(db_sizes.values()),
            "evidence_file_count": evidence_file_count,
            "records_per_second": round(evidence_file_count / ingest_seconds, 3) if ingest_seconds else None,
        },
        "summary": {
            "document_match_count": _summary_count(run_payload, "document_match_count"),
            "file_candidate_count": _summary_count(run_payload, "file_candidate_count"),
            "search_match_count": _summary_count(search_payload, "match_count"),
        },
        "outputs": {
            "json": str(json_path),
            "markdown": str(markdown_path),
            "run_summary": str(run_output_dir / "rapidtriage-run-summary.json"),
        },
        "output_sizes": db_sizes,
        "stress_guidance": build_stress_guidance(
            file_count=evidence_file_count, peak_memory=peak_memory, ingest_seconds=ingest_seconds
        ),
    }
    write_result(payload, json_path)
    markdown_path.write_text(render_benchmark_markdown(payload), encoding="utf-8")
    return payload


def build_synthetic_benchmark_case(root: Path, *, file_count: int, keyword: str, overwrite: bool = False) -> None:
    if file_count < 1:
        raise BenchmarkError("file_count must be at least 1")
    if root.exists() and any(root.iterdir()) and not overwrite:
        raise BenchmarkError(f"synthetic evidence directory is not empty: {root}")
    root.mkdir(parents=True, exist_ok=True)
    docs = root / "Users" / "analyst" / "Documents"
    logs = root / "Windows" / "Logs"
    downloads = root / "Users" / "analyst" / "Downloads"
    docs.mkdir(parents=True, exist_ok=True)
    logs.mkdir(parents=True, exist_ok=True)
    downloads.mkdir(parents=True, exist_ok=True)
    for index in range(file_count):
        target_dir = docs if index % 3 == 0 else logs if index % 3 == 1 else downloads
        suffix = ".txt" if target_dir != downloads else ".log"
        token = keyword if index % 10 == 0 else "benign"
        (target_dir / f"bench-{index:06d}{suffix}").write_text(
            f"benchmark row={index} token={token} path={target_dir.name}\n",
            encoding="utf-8",
        )


def count_evidence_files(root: Path) -> int:
    return sum(1 for path in root.rglob("*") if path.is_file())


def collect_output_sizes(root: Path) -> dict[str, int]:
    sizes: dict[str, int] = {}
    if not root.is_dir():
        return sizes
    for path in root.rglob("*"):
        if path.is_file():
            sizes[str(path.relative_to(root))] = path.stat().st_size
    return sizes


def percentile(values: list[float], percent: int) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((percent / 100) * (len(ordered) - 1))))
    return ordered[index]


def render_benchmark_markdown(payload: Mapping[str, object]) -> str:
    metrics = payload.get("metrics") if isinstance(payload.get("metrics"), Mapping) else {}
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    environment = payload.get("environment") if isinstance(payload.get("environment"), Mapping) else {}
    return "\n".join(
        [
            "# RapidTriage Benchmark",
            "",
            f"- Generated at: `{payload.get('generated_at', '')}`",
            f"- Root: `{payload.get('root', '')}`",
            f"- Output: `{payload.get('output_dir', '')}`",
            "",
            "## Metrics",
            "",
            f"- Ingest time: `{metrics.get('ingest_seconds', 0)}` seconds",
            f"- Search p50: `{metrics.get('search_p50_seconds', 0)}` seconds",
            f"- Search p95: `{metrics.get('search_p95_seconds', 0)}` seconds",
            f"- Peak memory: `{metrics.get('memory_peak_bytes', 0)}` bytes",
            f"- Output size: `{metrics.get('run_output_size_bytes', 0)}` bytes",
            f"- Records/sec: `{metrics.get('records_per_second', '')}`",
            "",
            "## Environment",
            "",
            f"- Platform: `{environment.get('platform', '')}`",
            f"- Python: `{environment.get('python_implementation', '')} {environment.get('python_version', '')}`",
            "",
            "## Summary",
            "",
            f"- Document matches: `{summary.get('document_match_count', 0)}`",
            f"- File candidates: `{summary.get('file_candidate_count', 0)}`",
            f"- Search matches: `{summary.get('search_match_count', 0)}`",
            "",
            "## Stress Guidance",
            "",
            *[f"- {item}" for item in payload.get("stress_guidance", []) if isinstance(item, str)],
            "",
        ]
    )


def build_stress_guidance(*, file_count: int, peak_memory: int, ingest_seconds: float) -> list[str]:
    guidance = [
        "Use --read-only and --resume for multi-hour evidence runs.",
        "Keep benchmark output on fast local storage; external disks can dominate ingest time.",
    ]
    if file_count >= 100_000:
        guidance.append("100k+ synthetic records exercised: review p50/p95 search latency before increasing scope.")
    if peak_memory > 2 * 1024 * 1024 * 1024:
        guidance.append("Peak memory exceeded 2 GiB; consider tighter extract caps or smaller parser batches.")
    if ingest_seconds > 3600:
        guidance.append("Ingest exceeded one hour; preserve checkpoint/fingerprint files before retrying.")
    return guidance
