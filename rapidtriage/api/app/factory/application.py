"""The API application: its routers, state, startup and shutdown."""

from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI

from .... import __version__
from ....core.case_access_policy import CASE_ACCESS_ENV
from ....core.case_db import CaseDatabase, open_case_database
from ....core.e01_lazy import ensure_lazy_trees_below, plans_below, remember_evidence
from ....core.jobs import RunJobStore, default_job_store
from ..analyses import ANALYSIS_RUNNER, TERMINAL_HOOKS, AnalysisOwner
from ..body_limit import HASH_SET_UPLOAD_MAX_BYTES, RequestBodyLimit, max_body_bytes
from ..case_access import case_access_dependency
from ..case_moves import CaseMoves
from ..case_workspace import CaseWorkspace
from ..client_watch import install_client_gone
from ..download_log import DownloadLog
from ..evidence_response import DEFAULT_RESPONSE, install_evidence_errors
from ..helpers import (
    job_output_dir,
    remember_source,
    resolve_case_db_path,
    run_output_dir_or_none,
    server_actor,
    token_actor,
)
from ..routes_actions import build_actions_router
from ..routes_analyses import build_analyses_router
from ..routes_case_db import build_case_db_router
from ..routes_cases import build_cases_router
from ..routes_derived import build_derived_router
from ..routes_document_look import build_document_look_router
from ..routes_explorers import build_explorers_router
from ..routes_flags import build_flags_router
from ..routes_installed_programs import build_installed_programs_router
from ..routes_ioc import build_ioc_router
from ..routes_media import build_media_router
from ..routes_memory import build_memory_router
from ..routes_meta import build_meta_router
from ..routes_pc_info import build_pc_info_router
from ..routes_reports import build_reports_router
from ..routes_review_tools import build_review_tools_router
from ..routes_run_plan import build_run_plan_router
from ..routes_runs import build_runs_router
from ..routes_search import build_search_router
from ..routes_search_index import build_search_index_router
from ..routes_telemetry import build_telemetry_router
from ..routes_user_activity import build_user_activity_router
from ..run_wait import RunWaits, chain_stop_signals
from ..runops.selection_export import remove_interrupted_copies
from ..search_index_service import (
    auto_build_on_completion,
    auto_incremental_after_analysis,
)
from .auth import _install_auth, _resolve_auth
from .console import _mount_console, _mount_manual
from .middleware import (
    SecurityHeaders,
    _install_latency_telemetry,
    run_write_guard,
)
from .validation_errors import _install_validation_errors

LOGGER = logging.getLogger(__name__)


def _serve_results(store: RunJobStore, case_workspace: CaseWorkspace) -> None:
    """Let the console read the on-demand trees of its runs. What was given as evidence is known first, so that nothing is written there."""
    jobs = store.list()
    for job in jobs:
        remember_source(job)
    try:
        for place in case_workspace.evidence_places():
            remember_evidence(place)
    except sqlite3.Error as exc:
        LOGGER.warning("the list of cases could not be read: %s", exc)
        if any(plans_below(output_dir) for job in jobs if (output_dir := job_output_dir(job)) is not None):
            store.add_notice("사건 목록을 읽을 수 없어, 이미지에서 꺼내지 않고 처리한 결과의 파일을 열지 않습니다. 사건 목록을 쓰는 다른 프로그램을 닫고 Rapid를 다시 시작하세요.")
        return
    for job in jobs:
        output_dir = job_output_dir(job)
        if output_dir is not None and output_dir.is_dir():
            ensure_lazy_trees_below(output_dir)


def _lifespan(
    store: RunJobStore, case_workspace: CaseWorkspace, analysis_owner: AnalysisOwner, run_waits: RunWaits, case_moves: CaseMoves
) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    """The app's startup and shutdown work."""

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # SIGTERM / Ctrl-C answers the waiting ``wait: true`` requests at once (the signal
        # handler only schedules the release on this loop), so the server stops in seconds.
        loop = asyncio.get_running_loop()
        restore_signals = chain_stop_signals(lambda: loop.call_soon_threadsafe(run_waits.release_all))
        # WHY: on-demand E01 trees read evidence from the image only while a provider serves them; restart one per earlier run.
        _serve_results(store, case_workspace)
        for job in store.list():
            served = run_output_dir_or_none(job)
            for folder in remove_interrupted_copies(served) if served is not None else ():
                store.add_notice(
                    f"중단된 내보내기가 남긴 원본 파일의 사본을 지우지 못했습니다: {folder}. 이 폴더를 쓰는 프로그램을 닫고 Rapid를 다시 시작하거나 폴더를 직접 지우세요."
                )
        case_moves.clear_up_after_a_stop()
        try:
            yield
        finally:
            restore_signals()
        # Shutdown: queued runs never start (interrupted); cancel this app's running analyses at
        # their next unit, drop its queued ones.
        store.interrupt_queued()
        ANALYSIS_RUNNER.shutdown(owner=analysis_owner)

    return lifespan


def _include_routers(
    api: FastAPI,
    store: RunJobStore,
    *,
    case_workspace: CaseWorkspace,
    analysis_owner: AnalysisOwner,
    run_waits: RunWaits,
    case_moves: CaseMoves,
    case_db_roots: frozenset[str | Path],
) -> None:
    def open_request_case_database(raw_path: str | Path) -> CaseDatabase:
        return open_case_database(resolve_case_db_path(store, raw_path, case_db_roots))

    api.include_router(build_meta_router(store, case_workspace))
    case_db_router = build_case_db_router(store, open_request_case_database)
    api.include_router(case_db_router)
    api.include_router(build_actions_router(store, case_db_router))
    api.include_router(build_memory_router(store, case_db_router, case_workspace))
    api.include_router(build_runs_router(store, run_waits, case_workspace, analysis_owner))
    api.include_router(build_run_plan_router(store))
    api.include_router(build_cases_router(store, case_workspace, run_waits, case_moves))
    api.include_router(build_flags_router())
    api.include_router(build_derived_router(store))
    api.include_router(build_user_activity_router(store))
    api.include_router(build_installed_programs_router(store))
    api.include_router(build_pc_info_router(store))
    api.include_router(build_document_look_router(store))
    api.include_router(build_explorers_router(store))
    api.include_router(build_analyses_router(store, owner=analysis_owner))
    api.include_router(build_ioc_router(store))
    api.include_router(build_media_router(store))
    api.include_router(build_search_router(store))
    api.include_router(build_search_index_router(store, owner=analysis_owner))
    api.include_router(build_reports_router(store, owner=analysis_owner))
    api.include_router(build_telemetry_router(store))
    api.include_router(
        build_review_tools_router(
            store,
            open_request_case_database,
            lambda raw_path: resolve_case_db_path(store, raw_path, case_db_roots),
        )
    )


def _register_whoami(api: FastAPI, *, per_user_tokens: bool) -> None:
    @api.get("/api/whoami")
    def whoami() -> dict[str, object]:
        """The name this server records for the caller's writes (never the token).

        ``source``: ``token`` (per-user token), ``env`` (``RAPIDTRIAGE_REVIEWER``) or ``None``
        when the server names nobody (writes then fall back to the request's name or ``local-user``).
        """
        actor = server_actor()
        source = "token" if token_actor() else "env" if actor else None
        return {"actor": actor, "source": source, "per_user_tokens": per_user_tokens}


def create_app(
    job_store: RunJobStore | None = None,
    auth_token: str | None = None,
    require_auth: bool | None = None,
    case_db_roots: Iterable[str | Path] | None = None,
    auto_search_index: bool = False,
    cases_db_path: str | Path | None = None,
    tokens_file: str | Path | None = None,
) -> FastAPI:
    store = job_store or default_job_store()
    # Workspace case DB (cases, evidence, notes, processing snapshots); opened on first use.
    case_workspace = CaseWorkspace(store, Path(cases_db_path) if cases_db_path else None)
    store.case_intake = case_workspace.reader
    # Identifies this app's analyses in the process-wide runner.
    analysis_owner = AnalysisOwner(auto_search_index=auto_search_index)
    run_waits = RunWaits()
    case_moves = CaseMoves(store, case_workspace)
    # WHY: FastAPI's native OpenTelemetry logs exception messages and tracebacks (evidence paths)
    # and FASTAPI_OTEL_AUTO_CONFIGURE=true would add OTLP exporters; explicit off overrides both.
    api = FastAPI(
        title="rapidtriage local API",
        version=__version__,
        lifespan=_lifespan(store, case_workspace, analysis_owner, run_waits, case_moves),
        telemetry={"tracing": False, "metrics": False, "logs": False, "operation_spans": False, "auto_configure": False},
        **DEFAULT_RESPONSE,
    )
    api.state.analysis_owner = analysis_owner
    api.state.run_waits = run_waits
    api.state.case_workspace = case_workspace
    api.state.case_moves = case_moves
    if auto_search_index:
        # WHY: a finished analysis's persisted checkpoint contributes its confirmed evidence rows.
        store.set_completion_hook(
            "search-index", lambda run_store, job: auto_build_on_completion(run_store, job, owner=analysis_owner)
        )
        if auto_incremental_after_analysis not in TERMINAL_HOOKS:
            TERMINAL_HOOKS.append(auto_incremental_after_analysis)

    _install_validation_errors(api)
    install_evidence_errors(api)
    install_client_gone(api)
    auth = _resolve_auth(auth_token, require_auth, tokens_file)
    case_access_path = os.environ.get(CASE_ACCESS_ENV)
    if case_access_path and auth.user_tokens is None:
        raise RuntimeError(f"{CASE_ACCESS_ENV} requires per-user tokens")
    if case_access_path:
        api.router.dependencies.append(Depends(case_access_dependency(Path(case_access_path).expanduser(), case_workspace, store)))
    api.router.dependencies.append(Depends(run_write_guard(store)))
    api.state.auth_token = auth.expected_token
    api.state.case_db_roots = frozenset(case_db_roots or ())

    _install_latency_telemetry(api)
    _install_auth(api, auth, DownloadLog(store.state_path), case_grants=bool(case_access_path))
    # Outermost: 413 for an oversized body, by Content-Length before auth or any route reads it,
    # else once the bytes read pass the cap (audit GAP-6).
    api.add_middleware(RequestBodyLimit, max_bytes=max_body_bytes(), upload_max_bytes=HASH_SET_UPLOAD_MAX_BYTES)
    # WHY: added last, it wraps the 413 too, so no response leaves without the header that
    # stops a browser sniffing its bytes as HTML.
    api.add_middleware(SecurityHeaders)

    _include_routers(
        api,
        store,
        case_workspace=case_workspace,
        analysis_owner=analysis_owner,
        run_waits=run_waits,
        case_moves=case_moves,
        case_db_roots=api.state.case_db_roots,
    )
    _register_whoami(api, per_user_tokens=auth.user_tokens is not None)
    _mount_manual(api)
    _mount_console(api)
    return api
