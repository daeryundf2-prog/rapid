"""Carry an earlier run's review decisions into its replay (``run --replay-audit``).

A colleague replays a run from its audit on another machine or another copy
of the selection; the analysis repeats, but the examiner's review decisions
(case-JSON bookmarks and case-DB review marks: status, tags, note, report
flag) live beside the original output. :func:`carry_review_decisions` takes
each decision's cited output row from the original run, finds the same row in
the replay -- equal content once the original input root and output folder
are read as the replay's -- and records the decision there: a mark in the
replay's case DB, a bookmark in its case JSON. A row that changed, vanished or
cannot be told apart is not carried and is listed with the reason in
``rapidtriage-review-carryover.json``.
"""

from __future__ import annotations

from ..case import source_row_sha256
from .carry import (
    carry_review_decisions,
    not_carried_by_replay,
    original_outputs_id,
)
from .case_db_marks import _carry_case_db_marks
from .case_memory import _carry_case_memory
from .comparison import ADDED_PROVENANCE_DETAIL_KEYS
from .matching import _find_row
from .rows import CARRYOVER_FILE_NAME, CASE_JSON_FILE_NAME, RUN_SUMMARY_FILE_NAME, _Rows

__all__ = [
    "ADDED_PROVENANCE_DETAIL_KEYS",
    "CARRYOVER_FILE_NAME",
    "CASE_JSON_FILE_NAME",
    "RUN_SUMMARY_FILE_NAME",
    "_Rows",
    "_carry_case_db_marks",
    "_carry_case_memory",
    "_find_row",
    "carry_review_decisions",
    "not_carried_by_replay",
    "original_outputs_id",
    "source_row_sha256",
]
