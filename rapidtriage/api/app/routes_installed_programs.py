"""설치 프로그램 (installed-programs) routes: registry install-state rows joined with execution
traces, computed from a finished run's already-written artifact rows.

WHY: Follows the routes_user_activity.py pattern -- a pure core join (core/installed_programs.py)
read by a thin FastAPI route with its own run-output scan cache -- instead of the eager
WindowsInstalledProgramsSummaryProvider this view used to be served by, which re-parsed the whole
registry/execution trace a second time per run (evidence: its collect() called collect_cached on
both providers, and a run streams provider rows with use_cache=False, so nothing was memoized).
"""

from __future__ import annotations

import threading
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query

from ...core.installed_programs import (
    InstalledProgramRow,
    build_installed_program_rows,
    build_installed_program_summary,
    filter_installed_program_rows,
)
from ...core.jobs import RunJobStore
from ...core.triage_rules.antiforensics import INSTALL_TYPES, TRACE_TYPES
from .analyses import run_scope
from .helpers import get_output_path
from .jsonl_records import iter_output_rows

REGISTRY_KIND = "windows-registry"
EXECUTION_KINDS = ("windows-execution", "windows-prefetch")

# WHY: one scan of a large run's registry/execution evidence took tens of seconds, and /tree asks
# on every load (same cache shape as routes_user_activity.py's _ACTIVITY_CACHE).
_INSTALLED_PROGRAMS_CACHE: dict[str, tuple[tuple[tuple[str, int, int], ...], list[InstalledProgramRow]]] = {}
_INSTALLED_PROGRAMS_CACHE_LOCK = threading.Lock()
_INSTALLED_PROGRAMS_CACHE_MAX = 4


def _output_signature(store: RunJobStore, run_id: str) -> tuple[tuple[str, int, int], ...]:
    signature: list[tuple[str, int, int]] = []
    for kind in (REGISTRY_KIND, *EXECUTION_KINDS):
        try:
            stat = Path(get_output_path(store, run_id, f"artifacts_{kind}")).stat()
        except (HTTPException, OSError, TypeError):
            continue
        signature.append((kind, stat.st_mtime_ns, stat.st_size))
    return tuple(signature)


def _installed_program_rows(
    store: RunJobStore, run_id: str
) -> tuple[list[InstalledProgramRow], list[dict[str, object]]]:
    """Every registry-install / execution-trace row of the run, joined (cached by output signature), and the
    outputs that could not be read."""
    signature = _output_signature(store, run_id)
    with _INSTALLED_PROGRAMS_CACHE_LOCK:
        cached = _INSTALLED_PROGRAMS_CACHE.get(run_id)
        if cached is not None and cached[0] == signature:
            return cached[1], []
    rows, unreadable = _scan_installed_program_rows(store, run_id)
    if not unreadable:
        # WHY: a records file that is locked or gone can come back without the evidence output's own signature changing.
        with _INSTALLED_PROGRAMS_CACHE_LOCK:
            _INSTALLED_PROGRAMS_CACHE.pop(run_id, None)
            while len(_INSTALLED_PROGRAMS_CACHE) >= _INSTALLED_PROGRAMS_CACHE_MAX:
                _INSTALLED_PROGRAMS_CACHE.pop(next(iter(_INSTALLED_PROGRAMS_CACHE)))
            _INSTALLED_PROGRAMS_CACHE[run_id] = (signature, rows)
    return rows, unreadable


def _scan_installed_program_rows(
    store: RunJobStore, run_id: str
) -> tuple[list[InstalledProgramRow], list[dict[str, object]]]:
    unreadable: list[dict[str, object]] = []
    registry_rows: list[dict[str, object]] = []
    for _payload, row in iter_output_rows(store, run_id, REGISTRY_KIND, unreadable):
        if str(row.get("artifact_type") or "") in INSTALL_TYPES:
            details = row.get("details")
            if isinstance(details, dict):
                registry_rows.append(details)

    execution_rows: list[dict[str, object]] = []
    for kind in EXECUTION_KINDS:
        for _payload, row in iter_output_rows(store, run_id, kind, unreadable):
            artifact_type = str(row.get("artifact_type") or "")
            if artifact_type in TRACE_TYPES:
                details = row.get("details")
                if isinstance(details, dict):
                    execution_rows.append({**details, "artifact_type": artifact_type})

    return build_installed_program_rows(registry_rows, execution_rows), unreadable


def build_installed_programs_router(store: RunJobStore) -> APIRouter:
    router = APIRouter()

    @router.get("/api/runs/{run_id}/installed-programs")
    def get_installed_programs(
        run_id: str,
        include_system: bool = Query(default=False),
    ) -> dict[str, object]:
        """``{run_id, total, hidden_system_component_count, status_counts, risk_tag_counts, unreadable_outputs}``;
        a run with no registry-install/execution-trace rows returns a zeroed summary, not an error."""
        run_scope(store, run_id, require_ready=False)
        rows, unreadable = _installed_program_rows(store, run_id)
        summary = build_installed_program_summary(rows, include_system=include_system)
        return {"run_id": run_id, **summary, "unreadable_outputs": unreadable}

    @router.get("/api/runs/{run_id}/installed-programs/rows")
    def get_installed_programs_rows(
        run_id: str,
        include_system: bool = Query(default=False),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=250, ge=1, le=2000),
    ) -> dict[str, object]:
        """``{run_id, total, rows: [InstalledProgramRow.as_dict(), ...], unreadable_outputs: [{kind, reason}]}``;
        system-component rows are left out unless ``include_system`` is set (grid default-hide, 67a9676f's behavior)."""
        run_scope(store, run_id, require_ready=False)
        all_rows, unreadable = _installed_program_rows(store, run_id)
        rows = filter_installed_program_rows(all_rows, include_system=include_system)
        page = rows[offset : offset + limit]
        return {
            "run_id": run_id,
            "total": len(rows),
            "rows": [row.as_dict() for row in page],
            "unreadable_outputs": unreadable,
        }

    return router


def tree_installed_programs_node(store: RunJobStore, run_id: str) -> dict[str, object]:
    """``/tree`` ``installed-programs`` node (설치 프로그램): count is the visible (system-component
    rows left out) total, matching the grid's default-hide."""
    rows, _unreadable = _installed_program_rows(store, run_id)
    summary = build_installed_program_summary(rows, include_system=False)
    return {
        "id": "installed-programs",
        "label": "설치 프로그램",
        "count": int(summary["total"]),
        "collection": "installed-programs",
    }
