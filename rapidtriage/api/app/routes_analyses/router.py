"""The analysis routes and their router."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from ....core.jobs import RunJobStore
from ..analyses import (
    ANALYSIS_RUNNER,
    analysis_directory,
    analysis_payload,
    public_state,
    run_scope,
)
from ..helpers import server_actor
from ..query_filters import strict_query_filters
from ..text_filter import parse_text_query_or_422, parse_type_values_or_422
from ..triage_flags import is_flags_sort, parse_flag_query
from .row_queries import (
    AnalysisRowsQuery,
    parse_detail_filters,
    parse_in_use_filter,
    parse_sort_request,
)
from .rows import analysis_rows


class AnalysisCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(..., min_length=1, max_length=64)
    options: dict[str, Any] = Field(default_factory=dict)


def register_analysis_routes(router: APIRouter, store: RunJobStore, owner: object | None) -> None:
    """Submit, list, read and cancel analyses."""

    @router.post("/api/runs/{run_id}/analyses", status_code=202)
    def create_analysis(run_id: str, request: AnalysisCreateRequest) -> dict[str, object]:
        """Queue one analysis over a completed/failed run (409 while the same kind runs)."""
        scope = run_scope(store, run_id)
        state = ANALYSIS_RUNNER.submit(
            scope, request.kind.strip(), request.options, owner=owner, requested_by=server_actor() or "local-user"
        )
        return {
            "analysis_id": state["analysis_id"],
            "kind": state["kind"],
            "status": state["status"],
            "analysis": public_state(state),
        }

    @router.get("/api/runs/{run_id}/analyses")
    def list_analyses(run_id: str) -> dict[str, object]:
        """Every analysis of the run, newest first."""
        scope = run_scope(store, run_id, require_ready=False)
        return {"analyses": [public_state(state) for state in ANALYSIS_RUNNER.list_states(scope.output_dir)]}

    @router.get("/api/runs/{run_id}/analyses/{analysis_id}")
    def get_analysis(run_id: str, analysis_id: str) -> dict[str, object]:
        scope = run_scope(store, run_id, require_ready=False)
        return analysis_payload(scope.output_dir, analysis_id)

    @router.post("/api/runs/{run_id}/analyses/{analysis_id}/cancel")
    def cancel_analysis(run_id: str, analysis_id: str) -> dict[str, object]:
        """Request cancellation; the runner stops at its next unit boundary."""
        scope = run_scope(store, run_id, require_ready=False)
        directory = analysis_directory(scope.output_dir, analysis_id)
        state = ANALYSIS_RUNNER.cancel(scope.output_dir, directory.name, by=server_actor() or "local-user")
        if state is None:
            raise HTTPException(status_code=404, detail="분석을 찾을 수 없습니다")
        return public_state(state)


def register_analysis_row_routes(router: APIRouter, store: RunJobStore) -> None:
    """Result rows of an analysis."""

    @router.get("/api/runs/{run_id}/analyses/{analysis_id}/rows")
    def get_analysis_rows(
        run_id: str,
        analysis_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=1000),
        sort: str | None = Query(default=None),
        order: str | None = Query(default=None),
        locate: int | None = Query(default=None, ge=0),
        path_contains: str | None = Query(default=None),
        flag: list[str] = Query(default=[]),
        flag_grade: str | None = Query(default=None),
        source: list[str] = Query(default=[]),
        signature_kind: list[str] = Query(default=[]),
        recovery_method: list[str] = Query(default=[]),
        indicator_kind: list[str] = Query(default=[]),
        deletion_state: list[str] = Query(default=[]),
        in_use: str | None = Query(default=None),
        artifact_type: list[str] = Query(default=[]),
        q: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Result rows paged like an artifacts kind page; every row has ``record_index``.

        R3 §3.3 details filters (repeatable or comma-separated, exact values;
        unknown values are a 422 in Korean): ``source`` (ntfs-meta row source:
        mft / usn / timestamp-mismatch / timestamp-mismatch-system (the same rows of
        operating system and program folders) / logfile-transaction), ``signature_kind``
        (carve), ``recovery_method`` (carved / parsed / rejected), ``deletion_state``
        (carve: allocated / deleted / unallocated-candidate / unknown, the state of the
        source the match lies in) and ``indicator_kind``
        (cross-case ``details.kind``: md5 / sha1 / sha256 / path / artifact / phone /
        mail / address). They compose
        with ``path_contains``, ``flag`` and ``sort`` (a sorted page collects the
        matching record indices first, at most ``DETAIL_FILTER_SCAN_CAP`` rows).
        ``in_use`` (``true`` / ``false``; anything else is a Korean 422) keeps
        rows of in-use / deleted MFT records (``details.in_use``): the console's
        타임스탬프 불일치 node defaults to ``in_use=true`` with a sibling node for
        deleted records. The pagination reports it in ``details_filter``.

        특이사항: rows carry ``flags`` (kind ``analysis:<analysis_id>``) and the
        response reports ``flags_join``; ``flag``/``flag_grade`` filter and
        ``sort=flags`` orders A, B, C, unflagged, as on ``GET /artifacts``.

        ``sort`` (``timestamp`` | ``details.<name>``, optional ``:asc``/``:desc``)
        uses the whole-kind ``artifact_sort`` index over ``rows.jsonl`` of a
        finished analysis (cache key: run id + ``analysis:<id>#<row_count>`` +
        file size/mtime); ``locate`` adds ``sort.position``. While the analysis
        is queued/running the page keeps JSONL order and ``sort.status`` is
        ``unsupported`` with ``RUNNING_SORT_REASON`` (no index is built). Every
        reader (pages, ``path_contains``, the sort index) stops at the flushed
        ``row_count``: lines a running analysis is still writing are never served.

        An undeclared query parameter is a Korean 422 listing the supported
        ones (never ignored); the response echoes ``applied_filters``.
        """
        scope = run_scope(store, run_id, require_ready=False)
        state = analysis_payload(scope.output_dir, analysis_id)
        flag_sort = is_flags_sort(sort)
        flag_query = parse_flag_query(flag, flag_grade, sort_flags=flag_sort)
        sort_key, sort_order = parse_sort_request(None if flag_sort else sort, order)
        query = AnalysisRowsQuery(
            offset=offset,
            limit=limit,
            path_contains=path_contains.strip() if path_contains and path_contains.strip() else None,
            sort_key=sort_key,
            sort_order=sort_order or "asc",
            locate=locate,
            flag_query=flag_query,
            detail_filters=parse_detail_filters(source, signature_kind, recovery_method, indicator_kind, deletion_state),
            in_use=parse_in_use_filter(in_use),
            artifact_types=parse_type_values_or_422(artifact_type, param="artifact_type"),
            text_tokens=parse_text_query_or_422(q),
        )
        directory = analysis_directory(scope.output_dir, analysis_id)
        return analysis_rows(run_id, scope.output_dir, directory, state, query, applied_filters)


def build_analyses_router(store: RunJobStore, *, owner: object | None = None) -> APIRouter:
    """``owner`` tags submitted analyses so only that app's shutdown cancels them."""
    router = APIRouter()
    register_analysis_routes(router, store, owner)
    register_analysis_row_routes(router, store)
    return router
