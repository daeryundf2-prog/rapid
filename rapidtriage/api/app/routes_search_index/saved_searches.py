"""Saved search and search history routes."""

from __future__ import annotations

from fastapi import APIRouter, Query

from ....core.jobs import RunJobStore
from ..search_index_service import (
    SEARCH_HISTORY,
    completed_run,
    create_saved,
    delete_saved,
    get_saved,
    list_saved,
    search_history,
    update_saved,
)
from .bodies import SavedBody, SavedUpdateBody


def register_saved_search_routes(router: APIRouter, store: RunJobStore) -> None:
    """Saved searches and the search history."""

    @router.get("/api/runs/{run_id}/search/saved")
    def list_saved_searches(run_id: str) -> dict[str, object]:
        job, _output_dir = completed_run(store, run_id)
        SEARCH_HISTORY.flush()  # last counts of searches run from saved searches
        return {"run_id": run_id, "saved": list_saved(job, run_id)}

    @router.post("/api/runs/{run_id}/search/saved", status_code=201)
    def create_saved_search(run_id: str, body: SavedBody) -> dict[str, object]:
        job, _output_dir = completed_run(store, run_id)
        return create_saved(job, run_id, body.model_dump())

    @router.get("/api/runs/{run_id}/search/saved/{saved_id}")
    def get_saved_search(run_id: str, saved_id: int) -> dict[str, object]:
        job, _output_dir = completed_run(store, run_id)
        SEARCH_HISTORY.flush()
        return get_saved(job, run_id, saved_id)

    @router.put("/api/runs/{run_id}/search/saved/{saved_id}")
    def update_saved_search(run_id: str, saved_id: int, body: SavedUpdateBody) -> dict[str, object]:
        job, _output_dir = completed_run(store, run_id)
        return update_saved(job, run_id, saved_id, body.model_dump())

    @router.delete("/api/runs/{run_id}/search/saved/{saved_id}", status_code=204)
    def delete_saved_search(run_id: str, saved_id: int) -> None:
        job, _output_dir = completed_run(store, run_id)
        delete_saved(job, run_id, saved_id)

    @router.get("/api/runs/{run_id}/search/history")
    def get_search_history(run_id: str, limit: int = Query(50, ge=1, le=500)) -> dict[str, object]:
        job, _output_dir = completed_run(store, run_id)
        return {"run_id": run_id, "history": search_history(job, limit)}
