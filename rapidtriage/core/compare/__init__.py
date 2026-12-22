"""File comparison with review, citation and validation evidence."""

from __future__ import annotations

from .comparison import compare_many_paths, compare_paths
from .policy import CompareError, stable_payload_sha256
from .validation import build_compare_trusted_diff, compare_core_accuracy_gates

__all__ = [
    "CompareError",
    "build_compare_trusted_diff",
    "compare_core_accuracy_gates",
    "compare_many_paths",
    "compare_paths",
    "stable_payload_sha256",
]
