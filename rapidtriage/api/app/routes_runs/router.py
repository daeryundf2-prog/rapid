"""The router of the /api/runs routes."""

from __future__ import annotations

from fastapi import APIRouter

from ....core.jobs import RunJobStore
from ..case_workspace import CaseWorkspace
from ..run_wait import RunWaits
from .artifacts import register_artifact_routes, register_columnar_routes
from .documents import register_document_routes
from .extract import register_extract_routes
from .files import register_file_routes
from .indicators import register_indicator_routes
from .lifecycle import register_lifecycle_routes
from .outputs import register_overview_routes, register_result_routes
from .timeline import register_timeline_routes


def build_runs_router(
    store: RunJobStore,
    run_waits: RunWaits,
    workspace: CaseWorkspace,
) -> APIRouter:
    router = APIRouter()
    register_lifecycle_routes(router, store, run_waits, workspace)
    register_result_routes(router, store)
    register_overview_routes(router, store)
    register_timeline_routes(router, store)
    register_indicator_routes(router, store)
    register_artifact_routes(router, store)
    register_extract_routes(router, store)
    register_columnar_routes(router, store)
    register_file_routes(router, store)
    register_document_routes(router, store)
    return router
