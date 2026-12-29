"""Document row routes."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from ....core.jobs import RunJobStore
from ..helpers import get_named_output
from ..pagination import (
    DEFAULT_PAGE_LIMIT,
    DOCS_MATCHED_REQUIRES_ALL,
    MAX_PAGE_LIMIT,
    docs_page,
    is_software_document,
)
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
    """Document rows."""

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
        software: bool = Query(default=True),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Paged document listing.

        Default: pages ``results`` (the keyword hits), exactly the pre-r1
        contract, so shipped clients keep working. ``all=1`` pages
        ``candidates`` instead (every document the docs step saw, each with
        ``record_index``/``matched``/``text_status``…); with ``all=1``,
        ``order=documents-first`` lists written documents and mail before text and log files, and
        ``software=0`` leaves out the documents in the folders of Windows and programs and counts them in
        ``software_count``; ``matched=0``/``matched=1`` filter those candidates. ``matched=0``
        without ``all=1`` is a 400. Every page reports ``candidate_count``
        (all candidates) and ``matched_count`` (keyword hits). An undeclared query parameter is a Korean
        422 listing the supported ones; ``applied_filters`` echoes the filters.
        """
        if matched is False and not all_candidates:
            raise HTTPException(status_code=400, detail=DOCS_MATCHED_REQUIRES_ALL)
        wanted_kinds = parse_type_values_or_422(kind, param="kind")
        text_tokens = parse_text_query_or_422(q)
        payload = get_named_output(store, run_id, "docs")
        if wanted_kinds is None and text_tokens is None and software:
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
        folded = 0
        if not software:
            chosen = [row for row in all_rows if isinstance(row, dict) and (predicate is None or predicate(row))]
            kept = {id(row) for row in chosen if not is_software_document(payload, row)}
            folded = len(chosen) - len(kept)

            def predicate(row: Mapping[str, object]) -> bool:
                return id(row) in kept

        assert predicate is not None
        rows, pagination = filter_indexed_rows(
            all_rows, collection=collection, predicate=predicate, offset=offset, limit=limit
        )
        page = {key: value for key, value in base.items() if key not in (*omitted, collection)}
        page[collection] = rows
        page["record_count"] = len(all_rows)
        page["matched"] = pagination["matched"]
        if not software:
            page["software_count"] = folded
        page["pagination"] = pagination
        page["omitted_fields"] = list(omitted)
        return with_applied_filters(page, applied_filters)
