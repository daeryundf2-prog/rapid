"""Comparison of benchmark and stress results with trusted run logs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .constants import BENCHMARK_GAP_ID, STRESS_TEST_GAP_ID


def build_benchmark_trusted_diff(
    rapid_metrics: Mapping[str, object],
    trusted_metrics: Mapping[str, object],
    *,
    trusted_tool: str = "benchmark-threshold-manifest",
) -> dict[str, object]:
    metric_names = ("ingest_seconds", "search_p50_seconds", "search_p95_seconds", "memory_peak_bytes", "run_output_size_bytes")
    missing = [name for name in metric_names if name in trusted_metrics and name not in rapid_metrics]
    mismatched = []
    for name in metric_names:
        if name not in rapid_metrics or name not in trusted_metrics:
            continue
        rapid_value = numeric_value(rapid_metrics.get(name))
        trusted_value = numeric_value(trusted_metrics.get(name))
        tolerance = max(abs(trusted_value) * 0.05, 0.001)
        if abs(rapid_value - trusted_value) > tolerance:
            mismatched.append({"metric": name, "rapid": rapid_value, "trusted": trusted_value, "tolerance": tolerance})
    status = "pass" if trusted_metrics and not missing and not mismatched else "fail"
    return {
        "profile": "benchmark-trusted-hardware-threshold-diff-v1",
        "item_number": 66,
        "trusted_tool": trusted_tool,
        "status": status,
        "missing": missing,
        "mismatched": mismatched,
        "commercial_gap_ids": [BENCHMARK_GAP_ID],
        "commercial_claim_allowed": status == "pass",
    }


def build_stress_run_trusted_diff(
    rapid_scenarios: Sequence[Mapping[str, object]],
    trusted_scenarios: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "stress-run-log-manifest",
) -> dict[str, object]:
    rapid_index = {str(item.get("size_tb") or ""): stress_scenario_diff_value(item) for item in rapid_scenarios}
    trusted_index = {str(item.get("size_tb") or ""): stress_scenario_diff_value(item) for item in trusted_scenarios}
    missing = sorted(key for key in trusted_index if key not in rapid_index)
    unexpected = sorted(key for key in rapid_index if key not in trusted_index)
    mismatched = [
        {"size_tb": key, "rapid": rapid_index[key], "trusted": trusted_index[key]}
        for key in sorted(set(rapid_index).intersection(trusted_index))
        if rapid_index[key] != trusted_index[key]
    ]
    status = "pass" if trusted_scenarios and not missing and not unexpected and not mismatched else "fail"
    return {
        "profile": "stress-run-trusted-log-diff-v1",
        "item_number": 67,
        "trusted_tool": trusted_tool,
        "status": status,
        "missing": missing,
        "unexpected": unexpected,
        "mismatched": mismatched,
        "commercial_gap_ids": [STRESS_TEST_GAP_ID],
        "commercial_claim_allowed": status == "pass",
    }


def numeric_value(value: object) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def stress_scenario_diff_value(item: Mapping[str, object]) -> dict[str, object]:
    resource_caps = item.get("resource_caps") if isinstance(item.get("resource_caps"), Mapping) else {}
    return {
        "size_bytes": int(item.get("size_bytes") or 0),
        "checkpoint_interval_minutes": int(item.get("checkpoint_interval_minutes") or 0),
        "memory_percent_of_host": int(resource_caps.get("memory_percent_of_host") or 0),
        "parser_batch_size_hint": int(item.get("parser_batch_size_hint") or 0),
    }
