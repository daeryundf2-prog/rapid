"""The search history route."""

from __future__ import annotations

from fastapi import APIRouter, Query

from ....core.jobs import RunJobStore
from ..search_index_service import completed_run, search_history


def register_history_routes(router: APIRouter, store: RunJobStore) -> None:
    """The search history."""

    @router.get("/api/runs/{run_id}/search/history")
    def get_search_history(run_id: str, limit: int = Query(50, ge=1, le=500)) -> dict[str, object]:
        job, _output_dir = completed_run(store, run_id)
        return {"run_id": run_id, "history": search_history(job, limit)}
