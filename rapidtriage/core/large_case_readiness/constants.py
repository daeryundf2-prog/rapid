"""Versions, item numbers, scale targets and the input error."""

from __future__ import annotations

LARGE_CASE_READINESS_VERSION = "large-case-readiness-v1"
LARGE_SCALE_PERFORMANCE_MATRIX_VERSION = "large-scale-performance-readiness-matrix-v1"
LARGE_CASE_READINESS_ITEM_NUMBERS = list(range(66, 81))
LARGE_SCALE_TARGET_RECORD_COUNTS = [100_000, 1_000_000, 10_000_000]
DEFAULT_LARGE_CASE_P95_THRESHOLD_MS = 1_000.0
CASE_DB_PROFILE_TABLES = [
    "case_record",
    "evidence_source",
    "file_record",
    "hash_record",
    "artifact",
    "event",
    "indexed_document",
    "review_mark",
    "saved_search",
    "audit_event",
    "report_item",
    "job",
    "job_step",
]


class LargeCaseReadinessError(ValueError):
    """Raised when large-case readiness inputs are missing or malformed."""
