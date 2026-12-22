"""Case intake routes (AXIOM adoption E1): cases, evidence, case runs, notes, snapshots, problems.

Contract (docs/plans/axiom-adoption-2026-10-17.md §3.1). Errors are Korean:
404 (case / evidence / note / run not found), 409 (duplicate case number,
duplicate evidence number or path, run already linked, note already deleted,
run still active, output folder used by another queued/running run, hash already
running), 422 (body validation, path policy, evidence kind, mode, run root differs
from the evidence path, register-only evidence).
"""

from __future__ import annotations

from .case_runs import _write_snapshot_file
from .lookup import CASE_FIELD_LABELS
from .router import build_cases_router

__all__ = [
    "CASE_FIELD_LABELS",
    "_write_snapshot_file",
    "build_cases_router",
]
