"""The router of the review-tool routes."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from fastapi import APIRouter

from ....core.case_db import CaseDatabase
from ....core.jobs import RunJobStore
from .case_database import case_database_lookup
from .histogram import register_histogram_routes
from .row_context import register_row_context_routes
from .tags import register_tag_routes


def build_review_tools_router(
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
    resolve_request_case_db_path: Callable[[str | Path], Path] | None = None,
) -> APIRouter:
    router = APIRouter()
    case_database = case_database_lookup(store, open_request_case_database, resolve_request_case_db_path)
    register_tag_routes(router, case_database)
    register_histogram_routes(router, store, open_request_case_database, case_database)
    register_row_context_routes(router, store)
    return router
