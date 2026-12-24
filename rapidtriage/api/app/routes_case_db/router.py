"""The router of the case database, catalog and sample case routes."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from fastapi import APIRouter

from ....core.case_db import CaseDatabase
from ....core.jobs import RunJobStore
from ..helpers import resolve_case_db_path
from ..routes_review_tools import missing_case_database
from .catalog import register_catalog_routes, register_sample_case_routes
from .database import register_database_routes, register_saved_search_routes
from .reviews import register_review_routes


def build_case_db_router(
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
    resolve_request_catalog_path: Callable[[str | Path], Path],
) -> APIRouter:
    def open_existing_case_database(raw_path: str | Path) -> CaseDatabase:
        """The case DB a request names; 409 when there is no file, since opening it would create an empty case."""
        if not Path(raw_path).expanduser().is_file():
            # WHY: a path outside the allowed folders is refused first, so the answer does not tell which evidence files exist there.
            resolve_case_db_path(store, raw_path)
            raise missing_case_database()
        return open_request_case_database(raw_path)

    router = APIRouter()
    register_sample_case_routes(router, store)
    register_database_routes(router, store, open_request_case_database, open_existing_case_database)
    register_review_routes(router, store, open_existing_case_database)
    register_saved_search_routes(router, open_existing_case_database)
    register_catalog_routes(router, resolve_request_catalog_path)
    return router
