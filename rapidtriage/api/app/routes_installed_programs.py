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
from ...core.jobs import RunJobStore, read_output_json
from ...core.triage_rules.antiforensics import INSTALL_TYPES, TRACE_TYPES
from .analyses import run_scope
from .helpers import get_output_path
from .jsonl_records import jsonl_records_path
from .row_conditions import output_stamp
from .unread_outputs import mark_unread_node, recorded_rows, unread_list

REGISTRY_KIND = "windows-registry"
EXECUTION_KIND = "windows-execution"
_TRACE_INPUTS = {EXECUTION_KIND: TRACE_TYPES, "windows-prefetch": {"prefetch-file"}}

# WHY: one scan of a large run's registry/execution evidence took tens of seconds, and /tree asks
# on every load (same cache shape as routes_user_activity.py's _ACTIVITY_CACHE).
_INSTALLED_PROGRAMS_CACHE: dict[str, tuple[tuple[object, ...], list[InstalledProgramRow]]] = {}
_INSTALLED_PROGRAMS_CACHE_LOCK = threading.Lock()
_INSTALLED_PROGRAMS_CACHE_MAX = 4


def _output_signature(store: RunJobStore, run_id: str) -> tuple[object, ...]:
    signature: list[object] = []
    for kind in (REGISTRY_KIND, *_TRACE_INPUTS):
        try:
            path = Path(get_output_path(store, run_id, f"artifacts_{kind}"))
        except (HTTPException, OSError, TypeError):
            continue
        # A saved run can keep the same preview while the JSONL holding its rows changes.
        try:
            payload = read_output_json(path)
            records = jsonl_records_path(payload, path) if isinstance(payload, dict) else None
        except (OSError, ValueError, RecursionError):
            records = None  # recorded_rows reports the unreadable output during the scan.
        signature.append((kind, output_stamp(path, records)))
    return tuple(signature)


def _installed_program_rows(store: RunJobStore, run_id: str) -> tuple[list[InstalledProgramRow], dict[str, str]]:
    """Every registry-install / execution-trace row of the run, joined (cached by output signature), and
    why a kind could not be read (``{kind: reason}``)."""
    signature = _output_signature(store, run_id)
    with _INSTALLED_PROGRAMS_CACHE_LOCK:
        cached = _INSTALLED_PROGRAMS_CACHE.get(run_id)
        if cached is not None and cached[0] == signature:
            return cached[1], {}
    unread: dict[str, str] = {}
    rows = _scan_installed_program_rows(store, run_id, unread)
    if unread:
        return rows, unread
    with _INSTALLED_PROGRAMS_CACHE_LOCK:
        _INSTALLED_PROGRAMS_CACHE.pop(run_id, None)
        while len(_INSTALLED_PROGRAMS_CACHE) >= _INSTALLED_PROGRAMS_CACHE_MAX:
            _INSTALLED_PROGRAMS_CACHE.pop(next(iter(_INSTALLED_PROGRAMS_CACHE)))
        _INSTALLED_PROGRAMS_CACHE[run_id] = (signature, rows)
    return rows, unread


def _scan_installed_program_rows(store: RunJobStore, run_id: str, unread: dict[str, str]) -> list[InstalledProgramRow]:
    registry_rows: list[dict[str, object]] = []
    for row in recorded_rows(store, run_id, REGISTRY_KIND, unread):
        details = row.get("details")
        if str(row.get("artifact_type") or "") in INSTALL_TYPES and isinstance(details, dict):
            registry_rows.append(details)

    execution_rows: list[dict[str, object]] = []
    for kind, trace_types in _TRACE_INPUTS.items():
        for row in recorded_rows(store, run_id, kind, unread):
            artifact_type = str(row.get("artifact_type") or "")
            details = row.get("details")
            if artifact_type in trace_types and isinstance(details, dict):
                execution_rows.append({**details, "artifact_type": artifact_type})

    return build_installed_program_rows(registry_rows, execution_rows)


def build_installed_programs_router(store: RunJobStore) -> APIRouter:
    router = APIRouter()

    @router.get("/api/runs/{run_id}/installed-programs")
    def get_installed_programs(
        run_id: str,
        include_system: bool = Query(default=False),
    ) -> dict[str, object]:
        """``{run_id, total, hidden_system_component_count, status_counts, risk_tag_counts, unreadable_outputs}``;
        a run with no registry-install/execution-trace rows returns a zeroed summary, not an error.
        ``unreadable_outputs`` (``[{kind, reason}]``) names the kinds whose rows are missing here."""
        run_scope(store, run_id, require_ready=False)
        rows, unread = _installed_program_rows(store, run_id)
        summary = build_installed_program_summary(rows, include_system=include_system)
        return {"run_id": run_id, **summary, "unreadable_outputs": unread_list(unread)}

    @router.get("/api/runs/{run_id}/installed-programs/rows")
    def get_installed_programs_rows(
        run_id: str,
        include_system: bool = Query(default=False),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=250, ge=1, le=2000),
    ) -> dict[str, object]:
        """``{run_id, total, rows: [InstalledProgramRow.as_dict(), ...], unreadable_outputs}``; system-component
        rows are left out unless ``include_system`` is set (grid default-hide, 67a9676f's behavior)."""
        run_scope(store, run_id, require_ready=False)
        every, unread = _installed_program_rows(store, run_id)
        rows = filter_installed_program_rows(every, include_system=include_system)
        page = rows[offset : offset + limit]
        return {
            "run_id": run_id,
            "total": len(rows),
            "rows": [row.as_dict() for row in page],
            "unreadable_outputs": unread_list(unread),
        }

    return router


def tree_installed_programs_node(store: RunJobStore, run_id: str) -> dict[str, object]:
    """``/tree`` ``installed-programs`` node (설치 프로그램): count is the visible (system-component
    rows left out) total, matching the grid's default-hide."""
    rows, unread = _installed_program_rows(store, run_id)
    summary = build_installed_program_summary(rows, include_system=False)
    node = {
        "id": "installed-programs",
        "label": "설치 프로그램",
        "count": int(summary["total"]),
        "collection": "installed-programs",
    }
    return mark_unread_node(node, unread)
