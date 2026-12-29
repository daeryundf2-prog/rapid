"""Run and source-file search API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from ...core.archive_entry import ArchiveEntry
from ...core.jobs import RunJobStore
from ...core.keyword_packs import (
    KeywordPackError,
    keyword_pack_selection_profile,
    resolve_keyword_packs,
)
from ...core.search import SearchError, run_unified_search
from .analyses import AnalysisRowRef, analysis_row_ref
from .archive_entries import ViewerPath, resolve_allowed_source_target
from .finished_runs import get_finished_job
from .helpers import viewer_scratch
from .query_filters import strict_query_filters
from .runops import (
    attach_search_result_source_actions,
    build_archived_source_search,
    build_source_search,
)


def build_search_router(
    store: RunJobStore,
) -> APIRouter:
    router = APIRouter()

    @router.get("/api/runs/{run_id}/source-search")
    def search_source_file(
        run_id: str,
        path: ViewerPath,
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        keyword: list[str] = Query(..., min_length=1),
        limit: int = Query(100, ge=1, le=500),
        context: int = Query(120, ge=20, le=500),
        sqlite_resume_token: str | None = Query(default=None),
        file_resume_token: str | None = Query(default=None),
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_target(store, run_id, path, **row_ref)
        if isinstance(source_path, ArchiveEntry):
            return build_archived_source_search(
                source_path.archive_path,
                source_path.entry_name,
                keyword,
                limit=limit,
                context=context,
                sqlite_resume_token=sqlite_resume_token,
                file_resume_token=file_resume_token,
            )
        with viewer_scratch(store, run_id):
            return build_source_search(
                source_path,
                keyword,
                limit=limit,
                context=context,
                sqlite_resume_token=sqlite_resume_token,
                file_resume_token=file_resume_token,
            )


    # An undeclared query parameter is a Korean 422 (D26 #5: a dropped condition must not look applied).
    @router.get("/api/runs/{run_id}/search", dependencies=[Depends(strict_query_filters)])
    def search_run(
        run_id: str,
        keyword: list[str] = Query(..., min_length=1),
        ocr: bool = True,
        limit: int = Query(500, ge=1, le=1000),
        source: list[str] = Query(default=[]),
        extension: list[str] = Query(default=[]),
        path_contains: str | None = Query(default=None),
        search_mode: str = Query("exact", pattern="^(exact|fuzzy|regex)$"),
        fuzzy_distance: int = Query(1, ge=0, le=2),
        proximity_window: int = Query(0, ge=0, le=100),
        hide_known_good: bool = False,
        keyword_pack: list[str] = Query(default=[]),
    ) -> dict[str, object]:
        job = get_finished_job(store, run_id)
        try:
            selected_pack_names = [name.strip() for name in keyword_pack if name.strip()]
            keywords = resolve_keyword_packs(keyword, pack_names=selected_pack_names)
            payload = run_unified_search(
                job.summary,
                keywords,
                include_ocr=ocr,
                limit=limit,
                sources=source,
                extensions=extension,
                path_contains=path_contains,
                search_mode=search_mode,
                fuzzy_distance=fuzzy_distance,
                proximity_window=proximity_window,
                hide_known_good=hide_known_good,
            )
            payload["keyword_pack_selection_profile"] = keyword_pack_selection_profile(
                pack_names=selected_pack_names,
                keyword_count=len(keywords),
                expanded_keywords=keywords,
            )
            attach_search_result_source_actions(payload, run_id)
            # v1 scan search stays for the global box when a run has no index (plan search §3.3).
            payload["deprecated"] = True
            payload["successor"] = f"/api/runs/{run_id}/search/query"
            return payload
        except (SearchError, KeywordPackError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    return router
