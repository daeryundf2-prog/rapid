"""Triage benchmark runs and terabyte stress-test plans."""

from __future__ import annotations

from .constants import (
    BENCHMARK_SCALE_TARGETS,
    DEFAULT_BENCHMARK_FILE_COUNT,
    DEFAULT_BENCHMARK_KEYWORD,
    BenchmarkError,
)
from .runner import build_synthetic_benchmark_case, percentile, run_benchmark
from .scale import benchmark_core_accuracy_gates, scale_label
from .stress import build_stress_test_plan, stress_core_accuracy_gates
from .trusted_diff import build_benchmark_trusted_diff, build_stress_run_trusted_diff

__all__ = [
    "BENCHMARK_SCALE_TARGETS",
    "DEFAULT_BENCHMARK_FILE_COUNT",
    "DEFAULT_BENCHMARK_KEYWORD",
    "BenchmarkError",
    "benchmark_core_accuracy_gates",
    "build_benchmark_trusted_diff",
    "build_stress_run_trusted_diff",
    "build_stress_test_plan",
    "build_synthetic_benchmark_case",
    "percentile",
    "run_benchmark",
    "scale_label",
    "stress_core_accuracy_gates",
]
