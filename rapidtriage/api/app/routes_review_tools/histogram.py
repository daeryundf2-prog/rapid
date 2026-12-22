"""Category histogram and baseline routes."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from ....core.case_db import (
    CaseDatabase,
    CaseDatabaseError,
    create_histogram_baseline,
    get_histogram_baseline,
    list_histogram_baselines,
)
from ....core.case_db.run_locator import canonical_run_case
from ....core.jobs import RunJobStore
from ..finished_runs import get_finished_job
from ..helpers import resolve_request_reviewer
from ..tree import build_run_tree
from .case_database import _connection, review_tool_http_error

# Collections counted as one bar each (artifact kinds get one bar per kind).
HISTOGRAM_COLLECTIONS = ("files", "docs", "timeline", "indicators")


class HistogramBaselineCreateRequest(BaseModel):
    name: Any = None
    run_id: str | None = None
    created_by: str | None = None


def histogram_counts(tree: dict[str, Any]) -> dict[str, dict[str, object]]:
    """``{key: {label, count, group}}`` from ``build_run_tree``: one bar per collection / artifact kind."""
    counts: dict[str, dict[str, object]] = {}
    for node in tree.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        collection = str(node.get("collection") or "")
        if collection in HISTOGRAM_COLLECTIONS:
            counts[f"collection:{collection}"] = {
                "label": str(node.get("label") or collection),
                "count": int(node.get("count") or 0),
                "group": "collection",
            }
        elif collection == "artifacts" and node.get("id") == "artifacts":
            for group in node.get("children") or []:
                for kind_node in (group.get("children") or []) if isinstance(group, dict) else []:
                    kind = str(kind_node.get("kind") or "") if isinstance(kind_node, dict) else ""
                    if not kind or kind_node.get("artifact_type"):
                        continue
                    entry = counts.setdefault(
                        f"kind:{kind}", {"label": str(kind_node.get("label") or kind), "count": 0, "group": "artifact"}
                    )
                    # A kind split over domains (``artifacts:<kind>@<domain>``) sums back to the kind.
                    entry["count"] = int(entry["count"]) + int(kind_node.get("count") or 0)
    return counts


def compared_histogram(
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
    run_id: str,
    compare: int | None,
) -> dict[str, object]:
    """The run's category counts, with the baseline ``compare`` and the deltas when given."""
    job = get_finished_job(store, run_id)
    counts = histogram_counts(build_run_tree(store, run_id))
    database_path, case_id = canonical_run_case(job.summary, run_id)
    baseline: dict[str, object] | None = None
    if compare is not None:
        if not database_path.is_file():
            raise HTTPException(status_code=404, detail=f"기준선을 찾을 수 없습니다: {compare} (케이스 DB 없음)")
        opened = open_request_case_database(database_path)
        with _connection(opened, case_id) as connection:
            try:
                baseline = get_histogram_baseline(connection, case_id, compare)
            except CaseDatabaseError as exc:
                raise review_tool_http_error(exc) from exc
    base_counts = baseline.get("counts") if isinstance(baseline, dict) else None
    base_counts = base_counts if isinstance(base_counts, dict) else {}
    bars: list[dict[str, object]] = []
    for key in sorted(set(counts) | set(base_counts)):
        current = counts.get(key)
        previous = base_counts.get(key) if isinstance(base_counts.get(key), dict) else None
        count = int(current["count"]) if current else 0
        bar: dict[str, object] = {
            "key": key,
            "label": str((current or previous or {}).get("label") or key),
            "group": str((current or {}).get("group") or ("artifact" if key.startswith("kind:") else "collection")),
            "count": count,
        }
        if baseline is not None:
            base = int(previous.get("count") or 0) if previous else 0
            bar["baseline_count"] = base
            bar["delta"] = count - base
        bars.append(bar)
    bars.sort(key=lambda bar: (-int(bar["count"]), str(bar["label"])))
    payload: dict[str, object] = {
        "command": "run.histogram",
        "run_id": run_id,
        "case_id": case_id,
        "bars": bars,
        "total": sum(int(bar["count"]) for bar in bars),
    }
    if baseline is not None:
        payload["baseline"] = {key: value for key, value in baseline.items() if key != "counts"}
        payload["baseline_total"] = sum(int(bar.get("baseline_count") or 0) for bar in bars)
    return payload


def register_histogram_routes(
    router: APIRouter,
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
    case_database: Callable[..., CaseDatabase | None],
) -> None:
    """Histogram baselines and a run's histogram."""

    @router.get("/api/cases/{case_id}/histogram-baselines")
    def list_baselines(
        case_id: str,
        run_id: str | None = Query(None),
        database: str | None = Query(None),
    ) -> dict[str, object]:
        opened = case_database(case_id, run_id, database, must_exist=False)
        if opened is None:
            return {"command": "case.histogram-baselines", "case_id": case_id, "exists": False, "baselines": []}
        with _connection(opened, case_id) as connection:
            baselines = list_histogram_baselines(connection, case_id)
        return {"command": "case.histogram-baselines", "case_id": case_id, "exists": True, "baselines": baselines}

    @router.post("/api/cases/{case_id}/histogram-baselines", status_code=201)
    def create_baseline(
        case_id: str,
        request: HistogramBaselineCreateRequest,
        run_id: str | None = Query(None),
        database: str | None = Query(None),
    ) -> dict[str, object]:
        """Saves the counts of ``request.run_id`` (default: the ``run_id`` query) as computed by the server."""
        source_run = request.run_id or run_id
        if not source_run:
            raise HTTPException(status_code=422, detail="기준선으로 저장할 처리 작업(run_id)이 필요합니다")
        opened = case_database(case_id, run_id or (None if database else source_run), database)
        assert opened is not None
        counts = histogram_counts(build_run_tree(store, source_run))
        with _connection(opened, case_id) as connection:
            try:
                baseline = create_histogram_baseline(
                    connection,
                    case_id,
                    name=request.name,
                    run_id=source_run,
                    counts=counts,
                    actor=resolve_request_reviewer(request.created_by) or "local-user",
                )
            except CaseDatabaseError as exc:
                raise review_tool_http_error(exc) from exc
        return {"command": "case.histogram-baselines.create", "baseline": baseline}

    @router.get("/api/runs/{run_id}/histogram")
    def run_histogram(run_id: str, compare: int | None = Query(None, ge=1)) -> dict[str, object]:
        """Category counts of the run; with ``compare`` also the baseline count and delta per bar."""
        return compared_histogram(store, open_request_case_database, run_id, compare)
