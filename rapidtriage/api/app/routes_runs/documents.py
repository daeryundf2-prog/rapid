"""Document row and text report routes."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse

from ....core.jobs import RunJobStore
from ..constants import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT
from ..helpers import get_named_output, get_output_path
from ..pagination import DOCS_MATCHED_REQUIRES_ALL, docs_page
from ..query_filters import strict_query_filters, with_applied_filters
from ..text_filter import (
    combine_predicates,
    filter_indexed_rows,
    nfc_fold,
    parse_text_query_or_422,
    parse_type_values_or_422,
    row_matches_text,
)


def register_document_routes(router: APIRouter, store: RunJobStore) -> None:
    """Document rows and the text report."""

    @router.get("/api/runs/{run_id}/docs")
    def get_run_docs(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        all_candidates: bool = Query(default=False, alias="all"),
        matched: bool | None = Query(default=None),
        kind: list[str] = Query(default=[]),
        q: str | None = Query(default=None),
        order: Literal["documents-first"] | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Paged document listing.

        Default: pages ``results`` (the keyword hits), exactly the pre-r1
        contract, so shipped clients keep working. ``all=1`` pages
        ``candidates`` instead (every document the docs step saw, each with
        ``record_index``/``matched``/``text_status``…); with ``all=1``,
        ``order=documents-first`` lists written documents and mail before text and log files, and
        ``matched=0``/``matched=1`` filter those candidates. ``matched=0``
        without ``all=1`` is a 400. Every page reports ``candidate_count``
        (all candidates) and ``matched_count`` (keyword hits). An undeclared query parameter is a Korean
        422 listing the supported ones; ``applied_filters`` echoes the filters.
        """
        if matched is False and not all_candidates:
            raise HTTPException(status_code=400, detail=DOCS_MATCHED_REQUIRES_ALL)
        wanted_kinds = parse_type_values_or_422(kind, param="kind")
        text_tokens = parse_text_query_or_422(q)
        payload = get_named_output(store, run_id, "docs")
        if wanted_kinds is None and text_tokens is None:
            return with_applied_filters(
                docs_page(payload, all_candidates=all_candidates, matched=matched, documents_first=order is not None, offset=offset, limit=limit, cursor=cursor),
                applied_filters,
            )
        base = docs_page(payload, all_candidates=all_candidates, matched=matched, documents_first=order is not None, offset=0, limit=0)
        collection = "candidates" if all_candidates else "results"
        omitted = ("results", "manifest") if all_candidates else ("candidates", "manifest")
        all_rows = base.get(collection) if isinstance(base.get(collection), list) else []
        predicate = combine_predicates(
            (lambda row: nfc_fold(row.get("kind")) in wanted_kinds) if wanted_kinds else None,
            (lambda row: row_matches_text(row, text_tokens, collection="docs")) if text_tokens else None,
        )
        assert predicate is not None
        rows, pagination = filter_indexed_rows(
            all_rows, collection=collection, predicate=predicate, offset=offset, limit=limit
        )
        page = {key: value for key, value in base.items() if key not in (*omitted, collection)}
        page[collection] = rows
        page["record_count"] = len(all_rows)
        page["matched"] = pagination["matched"]
        page["pagination"] = pagination
        page["omitted_fields"] = list(omitted)
        return with_applied_filters(page, applied_filters)


    @router.get("/api/runs/{run_id}/report", response_class=PlainTextResponse)
    def get_run_report(run_id: str) -> str:
        path = get_output_path(store, run_id, "report")
        return path.read_text(encoding="utf-8")
