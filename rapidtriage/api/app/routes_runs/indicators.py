"""Indicator routes."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query

from ....core.indicators import (
    IndicatorSummaryError,
    build_indicator_ti_enrichment_package,
)
from ....core.jobs import RunJobStore
from ..case_workspace import checked_local_path
from ..constants import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT
from ..helpers import get_named_output
from ..list_view import parse_view, project_page
from ..pagination import paginate_payload
from ..query_filters import strict_query_filters, with_applied_filters
from ..text_filter import (
    combine_predicates,
    filter_indexed_rows,
    nfc_fold,
    parse_text_query_or_422,
    parse_type_values_or_422,
    row_matches_text,
)


def register_indicator_routes(router: APIRouter, store: RunJobStore) -> None:
    """Indicators and their threat-intelligence enrichment."""

    @router.get("/api/runs/{run_id}/indicators")
    def get_run_indicators(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        indicator_type: list[str] = Query(default=[], alias="type"),
        q: str | None = Query(default=None),
        view: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Paged indicators with optional server-side ``type`` and ``q`` filters."""
        list_view = parse_view(view)
        wanted_types = parse_type_values_or_422(indicator_type, param="type")
        text_tokens = parse_text_query_or_422(q)
        payload = get_named_output(store, run_id, "indicators")
        if wanted_types is None and text_tokens is None:
            page = paginate_payload(payload, "indicators", offset=offset, limit=limit, cursor=cursor)
            return with_applied_filters(project_page(page, "indicators") if list_view else page, applied_filters)
        predicate = combine_predicates(
            (lambda row: nfc_fold(row.get("type")) in wanted_types) if wanted_types else None,
            (lambda row: row_matches_text(row, text_tokens, collection="indicators")) if text_tokens else None,
        )
        assert predicate is not None
        all_rows = payload.get("indicators") if isinstance(payload.get("indicators"), list) else []
        rows, pagination = filter_indexed_rows(
            all_rows, collection="indicators", predicate=predicate, offset=offset, limit=limit
        )
        page = {key: value for key, value in payload.items() if key != "indicators"}
        page["indicators"] = rows
        page["record_count"] = len(all_rows)
        page["matched"] = pagination["matched"]
        page["pagination"] = pagination
        return with_applied_filters(project_page(page, "indicators") if list_view else page, applied_filters)


    @router.get("/api/runs/{run_id}/indicators/ti-enrichment")
    def get_run_indicator_ti_enrichment(
        run_id: str,
        ti_feed: list[str] = Query(default=[]),
        include_unmatched: bool = Query(False),
        limit: int = Query(250, ge=1, le=1000),
    ) -> dict[str, object]:
        payload = get_named_output(store, run_id, "indicators")
        try:
            return build_indicator_ti_enrichment_package(
                payload,
                ti_feeds=[
                    Path(checked_local_path(path, label="TI 피드", confine_to_analysis_roots=True)).resolve()
                    for path in ti_feed
                ],
                include_unmatched=include_unmatched,
                limit=limit,
            )
        except IndicatorSummaryError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
