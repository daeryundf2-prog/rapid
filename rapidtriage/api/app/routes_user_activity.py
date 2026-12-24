"""사용자 행위 (user activity) routes: known artifact rows across kinds, grouped by user and action.

WHY: Follows the 통합 보기 route pattern (routes_derived.py) -- one summary endpoint (categories +
직접/추정 chips) and one rows endpoint (the grid, filterable by user/action) -- but reads the run's
own per-kind artifact outputs directly (core/user_activity.py ARTIFACT_ACTION_MAP) instead of a
derived-table analysis, since the activity log needs its own time/user/action/target/app/basis
columns rather than the derived tables' value/count schema.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query

from ...core.jobs import RunJobStore
from ...core.user_activity import (
    ACTION_CATEGORY_ORDER,
    ARTIFACT_ACTION_MAP,
    ActivityRow,
    aggregate_user_activity,
    build_sid_name_map,
    classify_row,
)
from .analyses import run_scope
from .helpers import get_job, get_output_path
from .unread_outputs import mark_unread_node, recorded_rows, unread_list

ACCOUNT_KIND = "windows-os-account"


# WHY: one scan of a large run's artifact evidence took tens of seconds, and /tree asks on every load.
_ACTIVITY_CACHE: dict[str, tuple[tuple[tuple[str, int, int], ...], list[ActivityRow], dict[str, str]]] = {}
_ACTIVITY_CACHE_LOCK = threading.Lock()
_ACTIVITY_CACHE_MAX = 4


def _output_signature(store: RunJobStore, run_id: str) -> tuple[tuple[str, int, int], ...]:
    signature: list[tuple[str, int, int]] = []
    for kind in (ACCOUNT_KIND, *ARTIFACT_ACTION_MAP):
        try:
            stat = Path(get_output_path(store, run_id, f"artifacts_{kind}")).stat()
        except (HTTPException, OSError, TypeError):
            continue
        signature.append((kind, stat.st_mtime_ns, stat.st_size))
    return tuple(signature)


def _activity_rows(store: RunJobStore, run_id: str) -> tuple[list[ActivityRow], dict[str, str], dict[str, str]]:
    """Every classifiable row of the run's known artifact kinds, the run's SID->name map, and why a kind
    could not be read (``{kind: reason}``)."""
    signature = _output_signature(store, run_id)
    with _ACTIVITY_CACHE_LOCK:
        cached = _ACTIVITY_CACHE.get(run_id)
        if cached is not None and cached[0] == signature:
            return cached[1], cached[2], {}
    unread: dict[str, str] = {}
    activity_rows, sid_name_map = _scan_activity_rows(store, run_id, unread)
    if unread:
        # WHY: a rows file that comes back does not change the signature, so evidence read in part is never cached.
        return activity_rows, sid_name_map, unread
    with _ACTIVITY_CACHE_LOCK:
        _ACTIVITY_CACHE.pop(run_id, None)
        while len(_ACTIVITY_CACHE) >= _ACTIVITY_CACHE_MAX:
            _ACTIVITY_CACHE.pop(next(iter(_ACTIVITY_CACHE)))
        _ACTIVITY_CACHE[run_id] = (signature, activity_rows, sid_name_map)
    return activity_rows, sid_name_map, unread


def _evidence_roots(store: RunJobStore, run_id: str) -> tuple[str, ...]:
    """Folders that stand for the evidence volume, longest first: user folders count only below them."""
    summary = get_job(store, run_id).summary or {}
    source = summary.get("source") if isinstance(summary.get("source"), Mapping) else {}
    values = (summary.get("scan_scope_root"), source.get("analysis_root"), source.get("stage_dir"), summary.get("root"))
    return tuple(sorted({value for value in values if isinstance(value, str) and value}, key=len, reverse=True))


def _scan_activity_rows(
    store: RunJobStore, run_id: str, unread: dict[str, str]
) -> tuple[list[ActivityRow], dict[str, str]]:
    sid_name_map = build_sid_name_map(list(recorded_rows(store, run_id, ACCOUNT_KIND, unread)))

    evidence_roots = _evidence_roots(store, run_id)
    activity_rows: list[ActivityRow] = []
    for kind in ARTIFACT_ACTION_MAP:
        for row in recorded_rows(store, run_id, kind, unread):
            activity = classify_row(str(row.get("artifact_type") or ""), kind, row, evidence_roots)
            if activity is not None:
                activity_rows.append(activity)
    return activity_rows, sid_name_map


def build_user_activity_router(store: RunJobStore) -> APIRouter:
    router = APIRouter()

    @router.get("/api/runs/{run_id}/user-activity")
    def get_user_activity(run_id: str) -> dict[str, object]:
        """``{run_id, categories: [{id, label, count, direct_count, inferred_count,
        unknown_count}, ...], unreadable_outputs}`` (model §3): every action category is listed, 0-count
        categories included. ``unreadable_outputs`` (``[{kind, reason}]``) names the kinds whose rows are missing here."""
        run_scope(store, run_id, require_ready=False)
        activity_rows, sid_name_map, unread = _activity_rows(store, run_id)
        result = aggregate_user_activity(activity_rows, sid_name_map)
        return {"run_id": run_id, "categories": result["categories"], "unreadable_outputs": unread_list(unread)}

    @router.get("/api/runs/{run_id}/user-activity/rows")
    def get_user_activity_rows(
        run_id: str,
        user: str | None = Query(default=None),
        action: str | None = Query(default=None),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=250, ge=1, le=2000),
    ) -> dict[str, object]:
        """``{run_id, total, rows: [{time, user, user_sid, action, action_label, target, app,
        direct, basis, other_time, other_time_label}, ...], unreadable_outputs}`` (grid columns
        시각·사용자·행위·대상·앱·직접/추정·근거·참고 시각; ``time`` is empty when the row does not record it):
        ``user`` matches the display name or the raw value; ``action`` is one of the category ids."""
        run_scope(store, run_id, require_ready=False)
        activity_rows, sid_name_map, unread = _activity_rows(store, run_id)
        result = aggregate_user_activity(activity_rows, sid_name_map, user=user, action=action)
        rows = result["rows"]
        page = rows[offset : offset + limit]
        return {"run_id": run_id, "total": len(rows), "rows": page, "unreadable_outputs": unread_list(unread)}

    return router


def tree_user_activity_node(store: RunJobStore, run_id: str) -> dict[str, object]:
    """``/tree`` ``user-activity`` node (사용자 행위): one child per action category (model §3),
    0-count categories included so the tree always lists the full category set."""
    activity_rows, sid_name_map, unread = _activity_rows(store, run_id)
    result = aggregate_user_activity(activity_rows, sid_name_map)
    children = [
        {
            "id": f"user-activity:{entry['id']}",
            "label": entry["label"],
            "count": entry["count"],
            "collection": "user-activity",
            "kind": entry["id"],
            "direct_count": entry["direct_count"],
            "inferred_count": entry["inferred_count"],
            "unknown_count": entry["unknown_count"],
        }
        for entry in result["categories"]
    ]
    assert [child["kind"] for child in children] == list(ACTION_CATEGORY_ORDER)
    node = {
        "id": "user-activity",
        "label": "사용자 행위",
        "count": sum(int(child["count"]) for child in children),
        "collection": "user-activity",
        "children": children,
    }
    for child in children:
        mark_unread_node(child, unread)
    return mark_unread_node(node, unread)
