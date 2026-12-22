"""Benchmark execution over a real or synthetic case."""

from __future__ import annotations

import statistics
import time
import tracemalloc
from collections.abc import Mapping
from pathlib import Path

from ..docs import write_result
from ..run import run_triage_mode
from ..search import run_unified_search, stable_search_sha256
from .claims import performance_commercial_uplift_evidence
from .constants import (
    BENCHMARK_GAP_ID,
    BENCHMARK_NATIVE_CAPABILITIES,
    BENCHMARK_TRUSTED_DIFF_BLOCKER_66,
    DEFAULT_BENCHMARK_FILE_COUNT,
    DEFAULT_BENCHMARK_KEYWORD,
    BenchmarkError,
    now_iso,
)
from .scale import (
    benchmark_core_accuracy_gates,
    benchmark_environment_profile,
    benchmark_functional_profile,
    benchmark_release_threshold_profile,
    benchmark_report_grade_assessment,
    benchmark_scale_targets,
    build_benchmark_command_manifest,
    build_benchmark_scale_matrix,
    build_benchmark_scale_proof_manifest,
    build_benchmark_scale_validation_plan,
)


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

    json_path = output_dir / "rapidtriage-benchmark.json"
    markdown_path = output_dir / "rapidtriage-benchmark.md"
    db_sizes = collect_output_sizes(run_output_dir)
    metric_values = {
        "ingest_seconds": ingest_seconds,
        "memory_peak_bytes": peak_memory,
        "search_memory_peak_bytes": search_peak_memory,
        "search_deterministic": search_deterministic,
        "search_p50_seconds": statistics.median(search_latencies),
        "search_p95_seconds": percentile(search_latencies, 95),
        "run_output_size_bytes": sum(db_sizes.values()),
        "records_per_second": file_count / ingest_seconds if ingest_seconds else None,
    }
    release_threshold_profile = benchmark_release_threshold_profile(
        file_count=file_count,
        metrics=metric_values,
    )
    environment_profile = benchmark_environment_profile()
    scale_matrix = build_benchmark_scale_matrix(file_count=file_count)
    benchmark_manifest = build_benchmark_command_manifest(
        file_count=file_count,
        metrics=metric_values,
        environment_profile=environment_profile,
        release_threshold_profile=release_threshold_profile,
        scale_matrix=scale_matrix,
    )
    scale_proof_manifest = build_benchmark_scale_proof_manifest(
        file_count=file_count,
        metrics=metric_values,
        environment_profile=environment_profile,
        release_threshold_profile=release_threshold_profile,
        scale_matrix=scale_matrix,
        run_summary_path=run_output_dir / "rapidtriage-run-summary.json",
        benchmark_json_path=json_path,
        benchmark_markdown_path=markdown_path,
    )
    benchmark_validation_plan = build_benchmark_scale_validation_plan(
        file_count=file_count,
        metrics=metric_values,
        environment_profile=environment_profile,
        release_threshold_profile=release_threshold_profile,
        scale_proof_manifest=scale_proof_manifest,
    )
    payload: dict[str, object] = {
        "command": "benchmark",
        "generated_at": now_iso(),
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
            "scale_targets": benchmark_scale_targets(file_count),
        },
        "environment": environment_profile,
        "metrics": {
            "ingest_seconds": round(float(metric_values["ingest_seconds"] or 0), 6),
            "memory_peak_bytes": peak_memory,
            "search_memory_peak_bytes": search_peak_memory,
            "search_deterministic": bool(metric_values["search_deterministic"]),
            "search_p50_seconds": round(float(metric_values["search_p50_seconds"] or 0), 6),
            "search_p95_seconds": round(float(metric_values["search_p95_seconds"] or 0), 6),
            "search_latency_samples_seconds": [round(value, 6) for value in search_latencies],
            "run_output_size_bytes": int(metric_values["run_output_size_bytes"] or 0),
            "report_generation_seconds": None,
            "records_per_second": round(float(metric_values["records_per_second"] or 0), 3) if ingest_seconds else None,
        },
        "summary": {
            "document_match_count": _summary_count(run_payload, "document_match_count"),
            "file_candidate_count": _summary_count(run_payload, "file_candidate_count"),
            "search_match_count": _summary_count(search_payload, "match_count"),
            "commercial_gap_ids": [BENCHMARK_GAP_ID],
            "commercial_grade_ready": False,
        },
        "benchmark_native_capabilities": dict(BENCHMARK_NATIVE_CAPABILITIES),
        "benchmark_scale_matrix": scale_matrix,
        "benchmark_scale_proof_manifest": scale_proof_manifest,
        "benchmark_scale_proof_manifest_hash": scale_proof_manifest["manifest_hash"],
        "benchmark_report_grade_validation_plan": benchmark_validation_plan,
        "benchmark_report_grade_validation_plan_hash": benchmark_validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": benchmark_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": benchmark_validation_plan["blocking_slot_count"],
        "benchmark_command_manifest": benchmark_manifest,
        "benchmark_command_manifest_hash": benchmark_manifest["manifest_hash"],
        "functional_priority_profile": benchmark_functional_profile(
            file_count=file_count,
            metrics={
                **metric_values,
                "release_threshold_status": release_threshold_profile["status"],
            },
            benchmark_manifest=benchmark_manifest,
            scale_proof_manifest=scale_proof_manifest,
            validation_plan=benchmark_validation_plan,
        ),
        "release_threshold_profile": release_threshold_profile,
        "benchmark_report_grade_assessment": benchmark_report_grade_assessment(
            file_count=file_count,
            validation_plan=benchmark_validation_plan,
        ),
        "commercial_uplift_evidence": performance_commercial_uplift_evidence(
            item_number=66,
            validation_ids=[
                "scale matrix emitted",
                "ingest/search metrics captured",
                "memory/output size captured",
                "run summary linked",
                "environment and release threshold profile captured",
                "benchmark report-grade validation plan emitted",
            ],
            large_data_controls=[
                "100k/1M/10M scale targets are emitted in the benchmark matrix",
                "p50/p95 search latency and records/sec are recorded for the executed run",
                "peak Python memory and output byte totals are captured for release comparison",
                "run summary, benchmark JSON, and Markdown paths are preserved as evidence",
                "benchmark scale proof manifest records covered/missing 100k/1M/10M targets",
                "benchmark report-grade validation plan records ready evidence slots and external blocking slots",
            ],
            external_validation=[
                "published 100k/1M/10M hardware and OS benchmark matrix",
                "release threshold comparison under representative analyst hardware",
                "independent reproduction log for each target scale",
                BENCHMARK_TRUSTED_DIFF_BLOCKER_66,
            ],
        ),
        "core_accuracy_gates": benchmark_core_accuracy_gates(
            file_count=file_count,
            metrics={
                **metric_values,
                "release_threshold_status": release_threshold_profile["status"],
                "benchmark_manifest_hash": benchmark_manifest["manifest_hash"],
                "benchmark_scale_proof_manifest_hash": scale_proof_manifest["manifest_hash"],
            },
            run_summary_path=run_output_dir / "rapidtriage-run-summary.json",
            validation_plan=benchmark_validation_plan,
        ),
        "outputs": {
            "json": str(json_path),
            "markdown": str(markdown_path),
            "run_summary": str(run_output_dir / "rapidtriage-run-summary.json"),
        },
        "output_sizes": db_sizes,
        "stress_guidance": build_stress_guidance(file_count=file_count, peak_memory=peak_memory, ingest_seconds=ingest_seconds),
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
    threshold_profile = payload.get("release_threshold_profile") if isinstance(payload.get("release_threshold_profile"), Mapping) else {}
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
            f"- Release threshold status: `{threshold_profile.get('status', '')}`",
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
