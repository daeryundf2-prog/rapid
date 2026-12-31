"""The router of the case intake routes."""

from __future__ import annotations

from fastapi import APIRouter

from ....core.jobs import RunJobStore
from ..case_moves import CaseMoves
from ..case_workspace import CaseWorkspace
from ..run_wait import RunWaits
from .case_runs import register_case_run_routes
from .cases import register_case_routes, register_note_routes
from .evidence import register_evidence_routes
from .moves import register_move_routes


def build_cases_router(store: RunJobStore, workspace: CaseWorkspace, run_waits: RunWaits) -> APIRouter:
    router = APIRouter()
    register_case_routes(router, store, workspace)
    register_evidence_routes(router, store, workspace)
    register_case_run_routes(router, store, workspace, run_waits)
    register_note_routes(router, workspace)
    register_move_routes(router, workspace, CaseMoves(store, workspace))
    return router
