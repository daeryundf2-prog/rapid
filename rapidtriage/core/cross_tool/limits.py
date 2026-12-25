"""Row and mismatch-sample limits of a cross-tool comparison."""

from __future__ import annotations

MAX_ROWS_PER_TOOL = 100_000
# WHY: report size; the written report lists this many artifact record keys of a dataset, the comparison uses them all.
MAX_REPORT_KEYS = 5_000
MAX_RECORD_FIELD_DIFF_ROWS = 5_000
MAX_REGISTRY_FIELD_DIFF_ROWS = 5_000
MAX_NTFS_FIELD_DIFF_ROWS = 5_000
MAX_ESE_FIELD_DIFF_ROWS = 5_000
MAX_USN_STATE_REPLAY_FIELD_DIFF_ROWS = 5_000
MAX_OS_ACCOUNT_FIELD_DIFF_ROWS = 5_000
MAX_EXECUTION_ARTIFACT_FIELD_DIFF_ROWS = 5_000
MAX_USER_ACTIVITY_FIELD_DIFF_ROWS = 5_000
MAX_SYSTEM_ARTIFACT_FIELD_DIFF_ROWS = 5_000
MAX_BROWSER_FIELD_DIFF_ROWS = 5_000
MAX_MOBILE_FIELD_DIFF_ROWS = 5_000
MAX_MESSAGING_FIELD_DIFF_ROWS = 5_000
MAX_FIELD_MISMATCH_SAMPLES = 50
FUNCTIONAL_VALIDATION_BATCH_ID = "commercial-uplift-036-040"


class CrossToolValidationError(ValueError):
    """Raised when cross-tool validation inputs are invalid."""
