"""Large-case readiness report from SQLite FTS benchmarks and a Case DB profile."""

from __future__ import annotations

from .constants import (
    DEFAULT_LARGE_CASE_P95_THRESHOLD_MS,
    LARGE_CASE_READINESS_ITEM_NUMBERS,
    LARGE_SCALE_PERFORMANCE_MATRIX_VERSION,
    LargeCaseReadinessError,
)
from .report import build_large_case_readiness_report

__all__ = [
    "DEFAULT_LARGE_CASE_P95_THRESHOLD_MS",
    "LARGE_CASE_READINESS_ITEM_NUMBERS",
    "LARGE_SCALE_PERFORMANCE_MATRIX_VERSION",
    "LargeCaseReadinessError",
    "build_large_case_readiness_report",
]
