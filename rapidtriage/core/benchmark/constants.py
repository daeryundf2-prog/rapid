"""Benchmark defaults, scale targets, blockers and the shared error and clock."""

from __future__ import annotations

import datetime as dt

DEFAULT_BENCHMARK_FILE_COUNT = 100
DEFAULT_BENCHMARK_KEYWORD = "password"
DEFAULT_STRESS_SIZE_TB = (1, 5, 10)
DEFAULT_BENCHMARK_THRESHOLDS = {
    "search_p95_seconds": 2.0,
    "memory_peak_bytes": 512 * 1024 * 1024,
    "search_memory_peak_bytes": 512 * 1024 * 1024,
    "records_per_second_min": 25.0,
}
BENCHMARK_GAP_ID = "#66"
STRESS_TEST_GAP_ID = "#67"
BENCHMARK_SCALE_TARGETS = (100_000, 1_000_000, 10_000_000)
PERFORMANCE_BATCH_ID = "commercial-uplift-066-070"
FUNCTIONAL_SCALE_BATCH_ID = "commercial-uplift-031-035"
BENCHMARK_TRUSTED_DIFF_BLOCKER_66 = "trusted-benchmark-hardware-threshold-diff-missing"
STRESS_TRUSTED_DIFF_BLOCKER_67 = "trusted-stress-run-log-diff-missing"
BENCHMARK_REPORT_GRADE_VALIDATION_PLAN_VERSION = "benchmark-scale-report-grade-validation-plan-v1"
BENCHMARK_REPORT_GRADE_BLOCKERS = [
    "100k-representative-hardware-run-required",
    "1m-representative-hardware-run-required",
    "10m-representative-hardware-run-required",
    "trusted-threshold-manifest-required",
    "release-approved-threshold-comparison-required",
    "independent-reproduction-log-required",
]
STRESS_REPORT_GRADE_VALIDATION_PLAN_VERSION = "stress-test-report-grade-validation-plan-v1"
STRESS_REPORT_GRADE_BLOCKERS = [
    "actual-1tb-hardware-run-required",
    "actual-5tb-hardware-run-required",
    "actual-10tb-hardware-run-required",
    "trusted-run-log-manifest-required",
    "bottleneck-trace-required",
    "independent-reproduction-log-required",
]
BENCHMARK_NATIVE_CAPABILITIES = {
    "synthetic_case_generation": True,
    "existing_root_benchmark": True,
    "ingest_timing": True,
    "search_p50_p95_latency": True,
    "peak_python_memory_tracking": True,
    "published_hardware_matrix": False,
    "continuous_10m_record_gate": False,
}
STRESS_NATIVE_CAPABILITIES = {
    "stress_runbook_generation": True,
    "tb_scale_resource_estimation": True,
    "checkpoint_resume_requirements": True,
    "actual_1tb_10tb_execution": False,
    "independent_reproduction_logs": False,
}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


class BenchmarkError(ValueError):
    """Raised when benchmark input or output options are invalid."""
