"""Benchmark scale matrix, thresholds, manifests, validation plan and gates."""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..forensic_accuracy import build_accuracy_gate
from ..validation_state import move_unrecorded_slots, not_validated
from .constants import (
    BENCHMARK_GAP_ID,
    BENCHMARK_REPORT_GRADE_BLOCKERS,
    BENCHMARK_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    BENCHMARK_SCALE_TARGETS,
    BENCHMARK_TRUSTED_DIFF_BLOCKER_66,
    DEFAULT_BENCHMARK_THRESHOLDS,
    FUNCTIONAL_SCALE_BATCH_ID,
    now_iso,
)
from .trusted_diff import numeric_value


def build_benchmark_scale_matrix(*, file_count: int) -> list[dict[str, object]]:
    rows = []
    for target in BENCHMARK_SCALE_TARGETS:
        rows.append(
            {
                "target_records": target,
                "label": scale_label(target),
                "covered_by_this_run": file_count >= target,
                "commercial_gap_ids": [BENCHMARK_GAP_ID],
                "required_evidence": [
                    "benchmark JSON",
                    "benchmark Markdown",
                    "hardware profile",
                    "run summary",
                    "search latency distribution",
                ],
            }
        )
    return rows


def benchmark_environment_profile() -> dict[str, object]:
    return {
        "profile_version": "benchmark-environment-profile-v1",
        "captured_at": now_iso(),
        "python_version": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "commercial_gap_ids": [BENCHMARK_GAP_ID],
        "report_use_warning": "Preserve this environment block with benchmark JSON; results are not comparable without hardware/OS/dependency context.",
    }


def benchmark_release_threshold_profile(
    *,
    file_count: int,
    metrics: Mapping[str, object],
    thresholds: Mapping[str, float] | None = None,
) -> dict[str, object]:
    active_thresholds = dict(thresholds or DEFAULT_BENCHMARK_THRESHOLDS)
    search_p95 = numeric_value(metrics.get("search_p95_seconds"))
    memory_peak = numeric_value(metrics.get("memory_peak_bytes"))
    search_memory_peak = numeric_value(metrics.get("search_memory_peak_bytes"))
    deterministic = metrics.get("search_deterministic")
    records_per_second = numeric_value(metrics.get("records_per_second"))
    checks = [
        {
            "metric": "search_p95_seconds",
            "operator": "<=",
            "threshold": active_thresholds["search_p95_seconds"],
            "observed": round(search_p95, 6),
            "status": "pass" if search_p95 <= active_thresholds["search_p95_seconds"] else "fail",
        },
        {
            "metric": "memory_peak_bytes",
            "operator": "<=",
            "threshold": int(active_thresholds["memory_peak_bytes"]),
            "observed": int(memory_peak),
            "status": "pass" if memory_peak <= active_thresholds["memory_peak_bytes"] else "fail",
        },
        {
            "metric": "search_memory_peak_bytes",
            "operator": "<=",
            "threshold": int(active_thresholds["search_memory_peak_bytes"]),
            "observed": int(search_memory_peak),
            "status": "pass" if search_memory_peak <= active_thresholds["search_memory_peak_bytes"] else "fail",
        },
        {
            "metric": "search_deterministic",
            "operator": "==",
            "threshold": True,
            "observed": bool(deterministic),
            "status": "pass" if deterministic is True else "fail",
        },
        {
            "metric": "records_per_second",
            "operator": ">=",
            "threshold": active_thresholds["records_per_second_min"],
            "observed": round(records_per_second, 3),
            "status": "pass" if records_per_second >= active_thresholds["records_per_second_min"] else "fail",
        },
    ]
    failed = [item for item in checks if item["status"] != "pass"]
    return {
        "profile_version": "benchmark-release-threshold-profile-v1",
        "commercial_gap_ids": [BENCHMARK_GAP_ID],
        "status": "pass" if not failed else "needs-review",
        "file_count": file_count,
        "thresholds": active_thresholds,
        "checks": checks,
        "failed_check_count": len(failed),
        "trusted_threshold_manifest_attached": False,
        "trusted_diff_blocker": BENCHMARK_TRUSTED_DIFF_BLOCKER_66,
        "report_use_warning": "Default thresholds are internal guardrails only; attach a release-approved threshold manifest before commercial performance claims.",
    }


def build_benchmark_command_manifest(
    *,
    file_count: int,
    metrics: Mapping[str, object],
    environment_profile: Mapping[str, object],
    release_threshold_profile: Mapping[str, object],
    scale_matrix: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    manifest_core = {
        "profile_version": "benchmark-command-manifest-v1",
        "item_number": 34,
        "gap_id": "#34",
        "commercial_gap_ids": [BENCHMARK_GAP_ID],
        "file_count": file_count,
        "scale_targets": list(BENCHMARK_SCALE_TARGETS),
        "covered_scale_labels": [
            str(row.get("label"))
            for row in scale_matrix
            if isinstance(row, Mapping) and row.get("covered_by_this_run")
        ],
        "metrics": {
            "ingest_seconds": round(float(metrics.get("ingest_seconds") or 0), 6),
            "memory_peak_bytes": int(metrics.get("memory_peak_bytes") or 0),
            "search_p50_seconds": round(float(metrics.get("search_p50_seconds") or 0), 6),
            "search_p95_seconds": round(float(metrics.get("search_p95_seconds") or 0), 6),
            "run_output_size_bytes": int(metrics.get("run_output_size_bytes") or 0),
            "records_per_second": round(float(metrics.get("records_per_second") or 0), 3),
        },
        "environment_hash": hashlib.sha256(
            json.dumps(dict(environment_profile), sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "release_threshold_profile_hash": hashlib.sha256(
            json.dumps(dict(release_threshold_profile), sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "release_threshold_status": str(release_threshold_profile.get("status") or ""),
        "published_hardware_matrix_attached": False,
        "trusted_threshold_manifest_attached": False,
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def build_benchmark_scale_proof_manifest(
    *,
    file_count: int,
    metrics: Mapping[str, object],
    environment_profile: Mapping[str, object],
    release_threshold_profile: Mapping[str, object],
    scale_matrix: Sequence[Mapping[str, object]],
    run_summary_path: Path,
    benchmark_json_path: Path,
    benchmark_markdown_path: Path,
) -> dict[str, object]:
    environment_hash = hashlib.sha256(json.dumps(dict(environment_profile), sort_keys=True).encode("utf-8")).hexdigest()
    threshold_hash = hashlib.sha256(json.dumps(dict(release_threshold_profile), sort_keys=True).encode("utf-8")).hexdigest()
    metric_snapshot = {
        "file_count": file_count,
        "ingest_seconds": round(float(metrics.get("ingest_seconds") or 0), 6),
        "memory_peak_bytes": int(metrics.get("memory_peak_bytes") or 0),
        "search_p50_seconds": round(float(metrics.get("search_p50_seconds") or 0), 6),
        "search_p95_seconds": round(float(metrics.get("search_p95_seconds") or 0), 6),
        "records_per_second": round(float(metrics.get("records_per_second") or 0), 3),
        "run_output_size_bytes": int(metrics.get("run_output_size_bytes") or 0),
    }
    scale_rows = []
    for row in scale_matrix:
        target = int(row.get("target_records") or 0)
        covered = bool(row.get("covered_by_this_run"))
        scale_rows.append(
            {
                "target_records": target,
                "label": str(row.get("label") or scale_label(target)),
                "coverage_status": "covered-by-this-run" if covered else "external-run-required",
                "covered_by_this_run": covered,
                "observed_record_count": file_count if covered else 0,
                "missing_record_count": max(target - file_count, 0),
                "required_evidence": list(row.get("required_evidence") or []),
                "commercial_gap_ids": [BENCHMARK_GAP_ID],
            }
        )
    manifest_core: dict[str, object] = {
        "profile_version": "benchmark-scale-proof-manifest-v1",
        "item_number": 66,
        "commercial_gap_ids": [BENCHMARK_GAP_ID],
        "target_record_counts": list(BENCHMARK_SCALE_TARGETS),
        "executed_record_count": file_count,
        "covered_target_count": sum(1 for row in scale_rows if row["covered_by_this_run"]),
        "required_target_count": len(BENCHMARK_SCALE_TARGETS),
        "all_scale_targets_covered": all(bool(row["covered_by_this_run"]) for row in scale_rows),
        "scale_rows": scale_rows,
        "scale_rows_hash": hashlib.sha256(json.dumps(scale_rows, sort_keys=True).encode("utf-8")).hexdigest(),
        "metric_snapshot": metric_snapshot,
        "metric_snapshot_hash": hashlib.sha256(json.dumps(metric_snapshot, sort_keys=True).encode("utf-8")).hexdigest(),
        "environment_hash": environment_hash,
        "release_threshold_profile_hash": threshold_hash,
        "release_threshold_status": str(release_threshold_profile.get("status") or ""),
        "evidence_paths": {
            "benchmark_json": str(benchmark_json_path),
            "benchmark_markdown": str(benchmark_markdown_path),
            "run_summary": str(run_summary_path),
        },
        "blockers": [
            "published-100k-1m-10m-hardware-and-os-matrix-required",
            "trusted-benchmark-threshold-manifest-required",
            BENCHMARK_TRUSTED_DIFF_BLOCKER_66,
        ],
        "commercial_claim_allowed": False,
        "report_use_warning": "This manifest records the current benchmark run and missing scale targets; it is not proof of 100k/1M/10M commercial readiness unless every target is covered on representative hardware.",
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def build_benchmark_scale_validation_plan(
    *,
    file_count: int,
    metrics: Mapping[str, object],
    environment_profile: Mapping[str, object],
    release_threshold_profile: Mapping[str, object],
    scale_proof_manifest: Mapping[str, object],
) -> dict[str, object]:
    metric_keys = (
        "ingest_seconds",
        "memory_peak_bytes",
        "search_p50_seconds",
        "search_p95_seconds",
        "records_per_second",
        "run_output_size_bytes",
    )
    metric_snapshot = {key: metrics.get(key) for key in metric_keys}
    ready_slots = [
        {
            "id": "benchmark-scale-target-matrix",
            "status": "ready",
            "evidence": "100k/1M/10M target rows are emitted with covered/missing status.",
            "evidence_hash": str(scale_proof_manifest.get("scale_rows_hash") or ""),
        },
        {
            "id": "benchmark-metric-snapshot",
            "status": "ready",
            "evidence": "Ingest, search latency, records/sec, memory, and output-size metrics are captured.",
            "evidence_hash": hashlib.sha256(json.dumps(metric_snapshot, sort_keys=True).encode("utf-8")).hexdigest(),
        },
        {
            "id": "benchmark-environment-profile",
            "status": "ready",
            "evidence": "Python, OS, machine, and processor context are captured for comparability.",
            "evidence_hash": hashlib.sha256(
                json.dumps(dict(environment_profile), sort_keys=True).encode("utf-8")
            ).hexdigest(),
        },
        {
            "id": "benchmark-release-threshold-profile",
            "status": "ready",
            "evidence": "Internal release guardrail checks are captured without allowing commercial claims.",
            "evidence_hash": hashlib.sha256(
                json.dumps(dict(release_threshold_profile), sort_keys=True).encode("utf-8")
            ).hexdigest(),
        },
        {
            "id": "benchmark-output-paths",
            "status": "ready",
            "evidence": "Benchmark JSON, Markdown, and run-summary paths are preserved for handoff.",
            "evidence_hash": hashlib.sha256(
                json.dumps(dict(scale_proof_manifest.get("evidence_paths") or {}), sort_keys=True).encode("utf-8")
            ).hexdigest(),
        },
        {
            "id": "benchmark-scale-proof-manifest",
            "status": "ready",
            "evidence": "A stable scale-proof manifest hash binds metrics, environment, thresholds, and paths.",
            "evidence_hash": str(scale_proof_manifest.get("manifest_hash") or ""),
        },
    ]
    blocking_slots = [
        {
            "id": "benchmark-100k-representative-hardware-run",
            "status": "external-evidence-required",
            "blocker": "100k-representative-hardware-run-required",
            "required_artifacts": ["benchmark JSON", "hardware profile", "OS/dependency versions", "run summary"],
        },
        {
            "id": "benchmark-1m-representative-hardware-run",
            "status": "external-evidence-required",
            "blocker": "1m-representative-hardware-run-required",
            "required_artifacts": ["benchmark JSON", "hardware profile", "OS/dependency versions", "run summary"],
        },
        {
            "id": "benchmark-10m-representative-hardware-run",
            "status": "external-evidence-required",
            "blocker": "10m-representative-hardware-run-required",
            "required_artifacts": ["benchmark JSON", "hardware profile", "OS/dependency versions", "run summary"],
        },
        {
            "id": "benchmark-trusted-threshold-manifest",
            "status": "external-evidence-required",
            "blocker": "trusted-threshold-manifest-required",
            "required_artifacts": ["signed threshold manifest", "approved p95/memory/throughput budgets"],
        },
        {
            "id": "benchmark-release-approved-comparison",
            "status": "external-evidence-required",
            "blocker": "release-approved-threshold-comparison-required",
            "required_artifacts": ["threshold diff", "release reviewer signoff"],
        },
        {
            "id": "benchmark-independent-reproduction-log",
            "status": "external-evidence-required",
            "blocker": "independent-reproduction-log-required",
            "required_artifacts": ["independent run log", "machine profile", "result hash comparison"],
        },
    ]
    move_unrecorded_slots(ready_slots, blocking_slots)
    plan_core: dict[str, object] = {
        "profile_version": BENCHMARK_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 66,
        "commercial_gap_ids": [BENCHMARK_GAP_ID],
        "file_count": file_count,
        "target_record_counts": list(BENCHMARK_SCALE_TARGETS),
        "covered_target_count": int(scale_proof_manifest.get("covered_target_count") or 0),
        "all_scale_targets_covered": bool(scale_proof_manifest.get("all_scale_targets_covered")),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(BENCHMARK_REPORT_GRADE_BLOCKERS),
        "scale_proof_manifest_hash": str(scale_proof_manifest.get("manifest_hash") or ""),
        "commercial_claim_allowed": False,
        "report_use_warning": "This plan identifies what the local benchmark proves and which representative hardware artifacts are still required before performance claims.",
    }
    return {
        **plan_core,
        "validation_plan_hash": hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def scale_label(target: int) -> str:
    if target >= 1_000_000:
        return f"{target // 1_000_000}M"
    return f"{target // 1_000}k"


def benchmark_report_grade_assessment(
    *,
    file_count: int,
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    covered = [row["label"] for row in build_benchmark_scale_matrix(file_count=file_count) if row["covered_by_this_run"]]
    return {
        "component": "100k-1m-10m-record-benchmark",
        "status": "benchmark-run-captured" if covered else "small-benchmark-only",
        "commercial_gap_ids": [BENCHMARK_GAP_ID],
        "covered_scale_labels": covered,
        "benchmark_report_grade_validation_plan_hash": str((validation_plan or {}).get("validation_plan_hash") or ""),
        "report_grade_ready_slot_count": int((validation_plan or {}).get("ready_slot_count") or 0),
        "report_grade_blocking_slot_count": int((validation_plan or {}).get("blocking_slot_count") or 0),
        "ready_for_court_report": False,
        "blockers": [
            "published-hardware-and-os-matrix-required-for-performance-claims",
            "1m-and-10m-record-runs-should-be-executed-outside-unit-tests",
            "benchmark-results-are-operational-evidence-not-forensic-findings",
            BENCHMARK_TRUSTED_DIFF_BLOCKER_66,
        ],
        "recommended_validation": [
            "Preserve benchmark JSON/Markdown, run summary, hardware profile, dependency versions, and sample evidence manifest.",
            "Compare p50/p95 search latency and ingest records/sec against release thresholds before claiming large-case readiness.",
        ],
        "core_accuracy_gates": benchmark_core_accuracy_gates(
            file_count=file_count,
            metrics={},
            run_summary_path=None,
            validation_plan=validation_plan,
        ),
    }


def benchmark_functional_profile(
    *,
    file_count: int,
    metrics: Mapping[str, object],
    benchmark_manifest: Mapping[str, object],
    scale_proof_manifest: Mapping[str, object],
    validation_plan: Mapping[str, object],
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_SCALE_BATCH_ID,
        "item_number": 34,
        "gap_id": "#34",
        "component": "benchmark-command",
        "status": "implemented-synthetic-benchmark-validation-required",
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": {
            "file_count": file_count,
            "scale_targets": list(BENCHMARK_SCALE_TARGETS),
            "ingest_seconds": metrics.get("ingest_seconds"),
            "records_per_second_available": bool(file_count and metrics.get("ingest_seconds")),
            "search_p50_seconds": metrics.get("search_p50_seconds"),
            "search_p95_seconds": metrics.get("search_p95_seconds"),
            "memory_peak_bytes": metrics.get("memory_peak_bytes"),
            "run_output_size_bytes": metrics.get("run_output_size_bytes"),
            "release_threshold_status": metrics.get("release_threshold_status"),
            "benchmark_manifest_hash": str(benchmark_manifest.get("manifest_hash") or ""),
            "benchmark_scale_proof_manifest_hash": str(scale_proof_manifest.get("manifest_hash") or ""),
            "benchmark_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_hash") or ""),
            "covered_target_count": int(scale_proof_manifest.get("covered_target_count") or 0),
            "all_scale_targets_covered": bool(scale_proof_manifest.get("all_scale_targets_covered")),
            "report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "release_threshold_profile_hash": str(benchmark_manifest.get("release_threshold_profile_hash") or ""),
            "synthetic_or_existing_root_supported": True,
        },
        "blockers": [
            BENCHMARK_TRUSTED_DIFF_BLOCKER_66,
            "published-100k-1m-10m-hardware-and-os-matrix-required",
            "release-threshold-comparison-not-attached",
        ],
        "validation_evidence": [
            "benchmark-json-emits-functional-priority-profile",
            "unit-test-asserts-benchmark-profile-contract",
        ],
    }


def benchmark_core_accuracy_gates(
    *,
    file_count: int,
    metrics: Mapping[str, object],
    run_summary_path: Path | None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["scale matrix emitted", "hardware-scale limitation warning"]
    if metrics.get("ingest_seconds") is not None and metrics.get("search_p50_seconds") is not None:
        satisfied.append("ingest/search metrics captured")
    if metrics.get("memory_peak_bytes") is not None or metrics.get("run_output_size_bytes") is not None:
        satisfied.append("memory/output size captured")
    if run_summary_path is not None:
        satisfied.append("run summary linked")
    if metrics.get("release_threshold_status") is not None:
        satisfied.append("release threshold profile emitted")
    if metrics.get("benchmark_manifest_hash"):
        satisfied.append("benchmark command manifest hash emitted")
    if metrics.get("benchmark_scale_proof_manifest_hash"):
        satisfied.append("benchmark scale proof manifest emitted")
    if validation_plan:
        satisfied.append("benchmark report-grade validation plan emitted")
        if int(validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("benchmark report-grade ready slots emitted")
    evidence_refs = [
        f"file_count:{file_count}",
        f"run_summary:{run_summary_path or ''}",
        f"release_threshold_status:{metrics.get('release_threshold_status', '')}",
    ]
    if metrics.get("benchmark_manifest_hash"):
        evidence_refs.append(f"benchmark_manifest_hash:{metrics.get('benchmark_manifest_hash')}")
    if metrics.get("benchmark_scale_proof_manifest_hash"):
        evidence_refs.append(f"benchmark_scale_proof_manifest_hash:{metrics.get('benchmark_scale_proof_manifest_hash')}")
    if validation_plan and validation_plan.get("validation_plan_hash"):
        evidence_refs.append(f"benchmark_report_grade_validation_plan_hash:{validation_plan.get('validation_plan_hash')}")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted benchmark threshold diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            66,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def benchmark_scale_targets(file_count: int) -> list[str]:
    targets = []
    if file_count >= 100_000:
        targets.append("100k")
    if file_count >= 1_000_000:
        targets.append("1m")
    if file_count >= 10_000_000:
        targets.append("10m")
    return targets
