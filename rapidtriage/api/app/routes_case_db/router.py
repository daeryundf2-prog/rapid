"""The router of the case database and sample case routes."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from fastapi import APIRouter

from ....core.case_db import CaseDatabase
from ....core.jobs import RunJobStore
from ..earlier_decisions import register_earlier_decision_routes
from .database import register_database_routes, register_saved_search_routes
from .reviews import register_review_routes
from .sample_case import register_sample_case_routes


def build_case_db_router(
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
) -> APIRouter:
    router = APIRouter()
    register_sample_case_routes(router, store)
    register_database_routes(router, store, open_request_case_database)
    register_review_routes(router, store, open_request_case_database)
    register_earlier_decision_routes(router, store, open_request_case_database)
    register_saved_search_routes(router, open_request_case_database)
    return router
