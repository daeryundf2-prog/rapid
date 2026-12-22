"""Compare policy constants, error type and payload hash."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence


class CompareError(ValueError):
    """Raised when a compare request cannot be completed."""


def stable_payload_sha256(payload: Mapping[str, object] | Sequence[Mapping[str, object]]) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8", "backslashreplace")
    return hashlib.sha256(encoded).hexdigest()


COMPARE_GAP_ID = "#52"
COMPARE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "multi-evidence-compare-report-grade-validation-plan-v1"
COMPARE_NATIVE_CAPABILITIES = {
    "a_b_file_compare": True,
    "a_b_c_baseline_compare": True,
    "hash_compare_md5_sha1_sha256": True,
    "bounded_text_diff": True,
    "case_report_pivot": True,
    "compare_review_profile": True,
    "bounded_compare_notes": True,
    "binary_structure_aware_diff": False,
    "image_visual_diff": False,
    "sqlite_table_aware_diff": False,
    "persistent_compare_notes": False,
}
COMPARE_REPORT_GRADE_BLOCKERS = [
    "web-three-pane-compare-ui-required",
    "binary-structure-aware-diff-not-implemented",
    "visual-and-table-aware-diff-not-implemented",
    "timeline-aware-compare-not-implemented",
    "persistent-case-db-compare-notes-required",
    "comparison-context-and-analyst-selection-require-review-history",
    "compare-trusted-expected-diff-required",
]
COMPARE_TRUSTED_DIFF_BLOCKER = "compare-trusted-expected-diff-required"
COMPARE_TRUSTED_TOOLS = {
    "expected-diff-manifest",
    "analyst-compare-workbook",
    "beyond-compare-export",
    "git-diff-ground-truth",
    "vendor-compare-export",
}
