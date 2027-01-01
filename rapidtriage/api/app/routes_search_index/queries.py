"""Index status, index build, query, term count and hash lookup routes."""

from __future__ import annotations

import contextvars
import threading
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from ....core import telemetry
from ....core.jobs import RunJob, RunJobStore
from ....core.run_summary_file import unopened_row_outputs
from ....core.search_index.build import stale_reasons
from ....core.search_index.engine import (
    DEFAULT_BUDGET_SECONDS,
    Budget,
    QueryRequest,
    run_count,
    run_hashes,
    run_query,
    stale_index_warnings,
)
from ....core.search_index.hashsets import HashSetError, hash_set_path, read_hash_values
from ....core.search_index.query import QueryError, parse_query
from ....core.search_index.schema import INDEX_FILE_NAME
from ....core.search_index.textutil import normalize_hash
from ....core.source_paths import AmbiguousEvidencePathError, expand_evidence_path
from ....core.telemetry.derive import query_shape
from ..analyses import ANALYSIS_RUNNER, public_state
from ..helpers import allowed_source_roots, resolve_request_reviewer
from ..search_index_service import (
    QUERY_LIMITER,
    SEARCH_HISTORY,
    ReviewMarks,
    completed_run,
    index_status,
    submit_build,
)
from .bodies import HashesBody, IndexBuildBody, SearchCountBody, SearchQueryBody
from .worker import load_meta, query_error, run_cancellable

MAX_HASHES = 100_000
MAX_COUNT_TERMS = 5000
MAX_INVALID = 100


def record_search_telemetry(run_id: str, q: str, result: dict[str, object]) -> None:
    """``search_submitted`` + ``search_results_returned`` of a first result page."""
    telemetry.record("search_submitted", query_shape(parse_query(q)), run_id=run_id)
    page = result["page"] if isinstance(result.get("page"), dict) else {}
    total = page.get("total")
    hits = total if isinstance(total, int) else None
    telemetry.record(
        "search_results_returned",
        {
            "hit_count_bucket": telemetry.count_bucket(hits),
            "latency_bucket": telemetry.latency_bucket(result.get("elapsed_ms")),
            "zero_result": hits == 0 if hits is not None else not result.get("rows"),
            "backend": "fts",
            "truncated": bool(result.get("truncated")),
        },
        run_id=run_id,
    )


def _record_first_page(
    run_id: str, output_dir: Path, body: SearchQueryBody, result: dict[str, object], build_id: object
) -> None:
    """Queue the telemetry and history entry of a search's first page."""
    page = result["page"] if isinstance(result.get("page"), dict) else {}
    # Telemetry keeps the query's shape only; written off the event loop in this request's context.
    context = contextvars.copy_context()
    SEARCH_HISTORY.submit(lambda: context.run(record_search_telemetry, run_id, body.q, result))
    # One history entry per search (not per page), written off the event loop.
    SEARCH_HISTORY.record(
        output_dir,
        {
            "q": body.q,
            "options": body.options.model_dump(),
            "sort": body.sort,
            "view": body.view,
            "collapse": body.collapse,
            "total": page.get("total"),
            "total_exact": page.get("total_exact"),
            "elapsed_ms": result.get("elapsed_ms"),
            "build_id": build_id,
        },
        truncated=bool(result.get("truncated")),
    )


def _add_source_paths(job: RunJob, rows: object) -> None:
    """``source_path``: the hit's full path as every other list gives it (``path`` starts at the evidence root)."""
    roots = allowed_source_roots(job.summary or {}, job=job, evidence_only=True)
    for row in rows if isinstance(rows, list) else []:
        try:
            row["source_path"] = expand_evidence_path(str(row.get("path") or ""), roots) or None
        except AmbiguousEvidencePathError:
            row["source_path"] = row.get("path")


async def answer_query(store: RunJobStore, run_id: str, body: SearchQueryBody, request: Request) -> Any:
    """One result page of ``body``; a first page is also recorded in the history and telemetry."""
    job, output_dir = completed_run(store, run_id)
    index_path = output_dir / INDEX_FILE_NAME
    marks = ReviewMarks(job, run_id)
    query_request = QueryRequest(
        q=body.q,
        options=body.options.to_options(),
        cursor=body.page.cursor,
        limit=body.page.limit,
        sort=body.sort,
        collapse=body.collapse,
        facets=body.facets,
        histogram=body.histogram.bucket if body.histogram is not None else None,
        highlight=body.highlight,
        view=body.view,
        aggregates=body.aggregates,
    )
    built: dict[str, object] = {}

    def work(cancel: threading.Event) -> dict[str, object]:
        meta = load_meta(index_path)
        built["build_id"] = meta.get("build_id")
        result = run_query(
            index_path,
            meta,
            query_request,
            budget=Budget(DEFAULT_BUDGET_SECONDS, cancel),
            review_provider=marks.for_conditions,
            review_lookup=marks.overlay,
            hashset_resolver=hash_set_path,
            stale_reasons=stale_reasons(meta, job.summary or {}, output_dir, ANALYSIS_RUNNER.load_state),
        )
        marks.apply_truncation(result, uses_review=bool(result.pop("uses_review", False)))
        result["query"]["parsed"]["warnings"] += _unopened_output_warnings(job)  # type: ignore[index]
        _add_source_paths(job, result.get("rows"))
        return result

    slot = QUERY_LIMITER.acquire(run_id)
    try:
        result = await run_cancellable(request, work, slot)
    except QueryError as exc:
        return query_error(exc)
    if not body.page.cursor:
        _record_first_page(run_id, output_dir, body, result, built.get("build_id"))
    return {"run_id": run_id, **result}


def _unopened_output_warnings(job: RunJob) -> list[str]:
    """That the run named outputs outside its folder: the index holds none of their rows, however often it is built."""
    names = unopened_row_outputs(job.summary or {})
    return [f"처리 요약이 결과 폴더 밖의 파일을 가리켜 읽지 않은 결과가 있습니다: {', '.join(names)}. 그 안에 검색어가 있는지 확인하지 못했습니다"] if names else []


def _add_index_state(result: dict[str, object], job: RunJob, meta: dict[str, object], output_dir: Path) -> None:
    reasons = stale_reasons(meta, job.summary or {}, output_dir, ANALYSIS_RUNNER.load_state)
    result["index"] = {**result["index"], "stale": bool(reasons), "stale_reasons": reasons}  # type: ignore[dict-item]
    result["warnings"] = [*(result.get("warnings") or []), *stale_index_warnings(reasons), *_unopened_output_warnings(job)]  # type: ignore[misc]


async def answer_count(store: RunJobStore, run_id: str, body: SearchCountBody, request: Request) -> Any:
    """Totals of the terms from ``body.offset`` on, within the time budget."""
    if len(body.terms) > MAX_COUNT_TERMS:
        raise HTTPException(status_code=413, detail=f"검색어가 너무 많습니다(최대 {MAX_COUNT_TERMS:,}개)")
    job, output_dir = completed_run(store, run_id)
    index_path = output_dir / INDEX_FILE_NAME
    if body.offset > len(body.terms):
        raise HTTPException(status_code=400, detail="offset이 검색어 수보다 큽니다")
    marks = ReviewMarks(job, run_id)
    terms = [term.model_dump() for term in body.terms]

    def work(cancel: threading.Event) -> dict[str, object]:
        meta = load_meta(index_path)
        result = run_count(
            index_path,
            meta,
            terms,
            body.options.to_options(),
            offset=body.offset,
            budget=Budget(DEFAULT_BUDGET_SECONDS, cancel),
            review_provider=marks.for_conditions,
            review_truncated=lambda: marks.truncated,
            hashset_resolver=hash_set_path,
        )
        _add_index_state(result, job, meta, output_dir)
        return result

    slot = QUERY_LIMITER.acquire(run_id)
    try:
        result = await run_cancellable(request, work, slot)
    except QueryError as exc:
        return query_error(exc)
    return {"run_id": run_id, **result}


def _parse_hashes(
    hashes: list[str], wanted: set[str]
) -> tuple[list[tuple[str, str]], list[dict[str, object]], int]:
    """``(algorithm, value)`` pairs, the first ``MAX_INVALID`` rejected lines and how many were rejected."""
    pairs: list[tuple[str, str]] = []
    invalid: list[dict[str, object]] = []
    invalid_count = 0
    for line, raw in enumerate(hashes, start=1):
        text = str(raw or "").strip()
        if not text:
            continue
        normalized = normalize_hash(text)
        if normalized is not None and (not wanted or normalized[0] in wanted):
            pairs.append(normalized)
            continue
        invalid_count += 1
        if len(invalid) < MAX_INVALID:
            reason = (
                "해시 형식이 아닙니다(MD5 32자·SHA-1 40자·SHA-256 64자 16진수)"
                if normalized is None
                else f"요청한 알고리즘({', '.join(sorted(wanted))})이 아닙니다"
            )
            invalid.append({"line": line, "value": text[:80], "reason": reason})
    return pairs, invalid, invalid_count


async def answer_hashes(store: RunJobStore, run_id: str, body: HashesBody, request: Request) -> Any:
    """The indexed documents of a hash list or a stored hash set."""
    if body.hashes is not None and len(body.hashes) > MAX_HASHES:
        raise HTTPException(status_code=413, detail="해시 목록이 너무 큽니다(최대 100,000개)")
    if (body.hashes is None) == (body.hashset_id is None):
        raise HTTPException(status_code=400, detail="hashes 또는 hashset_id 중 하나만 주세요")
    job, output_dir = completed_run(store, run_id)
    index_path = output_dir / INDEX_FILE_NAME
    invalid: list[dict[str, object]] = []
    invalid_count = 0
    pairs: list[tuple[str, str]] = []
    wanted = set(body.algorithms)
    if body.hashset_id is not None:
        try:
            pairs = read_hash_values(body.hashset_id)
        except HashSetError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    else:
        pairs, invalid, invalid_count = _parse_hashes(body.hashes or [], wanted)
    if wanted:
        pairs = [pair for pair in pairs if pair[0] in wanted]

    def work(cancel: threading.Event) -> dict[str, object]:
        meta = load_meta(index_path)
        result = run_hashes(index_path, meta, pairs, budget=Budget(DEFAULT_BUDGET_SECONDS, cancel), docs_per_hash=body.docs_per_hash)
        payload = {**result, "index": {"build_id": meta.get("build_id")}}
        _add_index_state(payload, job, meta, output_dir)
        return payload

    slot = QUERY_LIMITER.acquire(run_id)
    try:
        result = await run_cancellable(request, work, slot)
    except QueryError as exc:
        return query_error(exc)
    return {"run_id": run_id, **result, "invalid": invalid, "invalid_count": invalid_count}


def register_index_routes(router: APIRouter, store: RunJobStore, owner: object | None) -> None:
    """Index status and build."""

    @router.get("/api/runs/{run_id}/search/index")
    def get_search_index(run_id: str) -> dict[str, object]:
        """Index status: ``none|building|ready|stale`` (+ the running build's AnalysisState)."""
        job, _output_dir = completed_run(store, run_id)
        return {"run_id": run_id, **index_status(job)}

    @router.post("/api/runs/{run_id}/search/index/build", status_code=202)
    def build_search_index(run_id: str, body: IndexBuildBody | None = None) -> dict[str, object]:
        """Queue a ``search-index`` analysis (409 while one runs or the run is not finished)."""
        completed_run(store, run_id)
        options = (body or IndexBuildBody()).model_dump()
        state = submit_build(store, run_id, options, owner=owner, requested_by=resolve_request_reviewer(None) or "local-user")
        return public_state(state)


def register_query_routes(router: APIRouter, store: RunJobStore) -> None:
    """Queries, term counts and hash lookups."""

    @router.post("/api/runs/{run_id}/search/query")
    async def search_query(run_id: str, body: SearchQueryBody, request: Request) -> Any:
        return await answer_query(store, run_id, body, request)

    @router.post("/api/runs/{run_id}/search/count")
    async def search_count(run_id: str, body: SearchCountBody, request: Request) -> Any:
        return await answer_count(store, run_id, body, request)

    @router.post("/api/runs/{run_id}/search/hashes")
    async def search_hashes(run_id: str, body: HashesBody, request: Request) -> dict[str, object]:
        return await answer_hashes(store, run_id, body, request)
