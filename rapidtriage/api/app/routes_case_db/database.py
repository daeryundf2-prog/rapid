"""Routes that import, count, search and save searches of a case database."""

from __future__ import annotations

import json
import sqlite3
import threading
import weakref
from collections.abc import Callable, Mapping
from dataclasses import asdict
from pathlib import Path

from fastapi import APIRouter, HTTPException

from ....core.case_db import ACTIVE_MARK_SQL, CaseDatabase, CaseDatabaseError
from ....core.case_db.given_case_id import stored_case_id
from ....core.case_db.run_attribution import run_is_imported
from ....core.case_db.run_case import find_run_case
from ....core.case_db.run_locator import canonical_run_case
from ....core.jobs import RunJobStore
from ....core.keyword_packs import KeywordPackError, resolve_keyword_packs
from ....core.local_paths import ANALYSIS_OUTPUT_ROOTS_ENV
from ....core.search import SearchError, load_run_summary
from ....core.submission import bookmark_in_report
from ..case_workspace import checked_run_summary_path
from ..finished_runs import get_finished_job
from ..helpers import (
    resolve_request_reviewer,
    run_source_filter,
    served_run_output_dir,
    summary_with_allowed_outputs,
)
from ..models import (
    CaseDbImportRunRequest,
    CaseDbSavedSearchListRequest,
    CaseDbSavedSearchRequest,
    CaseDbSearchRequest,
    RunCaseDbEnsureRequest,
)
from ..present_outputs import run_outputs_id

RUN_OUTPUT_REFUSED = (
    f"run_output 경로를 쓸 수 없습니다: 출력 루트({ANALYSIS_OUTPUT_ROOTS_ENV}) 안, 증거 루트 밖에 있는 "
    "처리 작업 출력 폴더(rapidtriage-run-summary.json)를 지정하세요"
)


def confined_run_summary(raw: str) -> tuple[dict[str, object], Callable[[str], bool] | None]:
    """The run summary named by an import's ``run_output`` and the filter for the paths it names.

    ``run_output`` (a run output folder or its summary file) is an output path:
    under the output roots, never in evidence (``checked_output_path``), the
    summary a regular JSON file of bounded size. A run made before the roots were
    set (output elsewhere) cannot be re-imported. Every refusal is the same 422,
    so the answer never tells whether a server path exists.
    """
    try:
        summary = load_run_summary(checked_run_summary_path(raw, label="처리 작업 출력(run_output)"))
        if not isinstance(summary, Mapping):
            raise ValueError("run summary is not a JSON object")
        allowed = run_source_filter(summary)
    except (HTTPException, SearchError, OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=422, detail=RUN_OUTPUT_REFUSED) from None
    return summary_with_allowed_outputs(summary, allowed), allowed


def _mark_counts(database_path: Path, case_id: str) -> tuple[dict[str, int], int, int]:
    """``(marks by status, marks in the report, cleared marks)``; all zero when the DB cannot be read."""
    by_status: dict[str, int] = {}
    in_report = 0
    cleared = 0
    try:
        connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
        try:
            # Cleared marks (back to defaults) stay in the DB for the audit
            # trail but are not review items: counted apart, never in by_status.
            for status, include, active, count in connection.execute(
                f"SELECT status, include_in_report, {ACTIVE_MARK_SQL} AS active, COUNT(*) FROM review_mark "
                "WHERE case_id = ? GROUP BY status, include_in_report, active",
                (case_id,),
            ):
                if not active:
                    cleared += int(count)
                    continue
                by_status[str(status)] = by_status.get(str(status), 0) + int(count)
                if include:
                    in_report += int(count)
        finally:
            connection.close()
    except sqlite3.Error:
        return {}, 0, 0
    return by_status, in_report, cleared


def _bookmark_counts(case_json: Path) -> tuple[int, int]:
    """``(bookmarks, bookmarks in the report)`` of the case JSON; zero when it is missing or unreadable."""
    if not case_json.is_file():
        return 0, 0
    try:
        payload = json.loads(case_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0, 0
    items = payload.get("bookmarks") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return 0, 0
    return len(items), sum(1 for item in items if isinstance(item, dict) and bookmark_in_report(item))


def review_counts(store: RunJobStore, run_id: str) -> dict[str, object]:
    """Review tallies of the run's case DB and case JSON."""
    job = get_finished_job(store, run_id)
    output_dir = served_run_output_dir(job)
    found = find_run_case(job.summary, run_id)
    database_path, case_id = found.database, found.case_id
    db_exists = database_path.is_file()
    by_status, db_include, cleared = _mark_counts(database_path, case_id) if db_exists else ({}, 0, 0)
    bookmarks, bookmarks_in_report = _bookmark_counts(output_dir / "rapidtriage-case.json")
    return {
        "command": "case-db.review-counts",
        "run_id": run_id,
        "database": str(database_path),
        "case_id": case_id,
        "exists": db_exists,
        "by_status": by_status,
        "cleared": cleared,
        "include_in_report": db_include,
        "case_json": {"bookmarks": bookmarks, "include_in_report": bookmarks_in_report},
        "report_candidates": db_include + bookmarks_in_report,
        "other_cases": [asdict(case) for case in found.others],
    }


_IMPORT_LOCKS: weakref.WeakValueDictionary[Path, threading.Lock] = weakref.WeakValueDictionary()
_IMPORT_LOCKS_GUARD = threading.Lock()


def _import_lock(database_path: Path) -> threading.Lock:
    """One import per case DB at a time in this server; the lock lives while a request holds it."""
    with _IMPORT_LOCKS_GUARD:
        lock = _IMPORT_LOCKS.get(database_path)
        if lock is None:
            lock = threading.Lock()
            _IMPORT_LOCKS[database_path] = lock
        return lock


def ensure_case_database(
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
    run_id: str,
    request: RunCaseDbEnsureRequest,
) -> dict[str, object]:
    """Import the run into its case DB unless a whole import of it is already there."""
    job = get_finished_job(store, run_id)
    output_dir = served_run_output_dir(job)
    default_database, default_case_id = canonical_run_case(job.summary, run_id)
    database_path = Path(request.database).expanduser().resolve() if request.database else default_database
    given_name = request.name if request.case_id else None
    given_case_id = request.case_id or (default_case_id if not request.database else f"run-{run_id}")
    case_name = request.name or f"rapidtriage run {run_id}"
    try:
        # WHY: two requests at once would both import the run and hold every evidence row twice.
        with _import_lock(database_path):
            database = open_request_case_database(database_path)
            with database.connect() as connection:
                # WHY: the import files the evidence rows under the stored case ID, so the check for an earlier import asks for it.
                case_id = stored_case_id(connection, given_case_id, given_name)
                already_imported = run_is_imported(connection, case_id, job.summary, api_run_id=run_id)
            import_result = None
            if not already_imported:
                import_result = database.import_run_output(
                    job.summary, case_id=given_case_id, case_name=given_name, new_case_name=case_name, api_run_id=run_id,
                    source_allowed=run_source_filter(job.summary),
                    actor=resolve_request_reviewer(None) or "local-user",
                    only_once=True,
                )
                if import_result.get("already_imported"):
                    already_imported, import_result = True, None
            storage = database.case_storage_summary(case_id)
        return {
            "command": "case-db.ensure-run",
            "run_id": run_id,
            "run_output": str(output_dir),
            "database": str(database_path),
            "case_id": case_id,
            "case_name": case_name,
            "outputs_id": run_outputs_id(job),
            "imported": not already_imported,
            "import_result": import_result,
            "storage": storage,
        }
    except (CaseDatabaseError, SearchError, OSError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except sqlite3.OperationalError as exc:
        if "locked" not in str(exc):
            raise
        raise HTTPException(
            status_code=409,
            detail=f"다른 작업이 이 케이스 DB에 쓰고 있어 준비하지 못했습니다: {database_path}. 끝난 뒤 다시 시도하세요.",
        ) from exc


def search_case_database(
    open_request_case_database: Callable[[str | Path], CaseDatabase], request: CaseDbSearchRequest
) -> dict[str, object]:
    """Keyword search of a case DB, optionally saved under ``save_as``."""
    try:
        keywords = resolve_keyword_packs(request.keywords, pack_names=request.keyword_packs)
        database = open_request_case_database(request.database)
        payload = database.search_case(
            case_id=request.case_id,
            keywords=keywords,
            limit=request.limit,
            cursor=request.cursor or "",
            sources=request.sources,
            metadata_filters=request.metadata_filters,
            review_status=request.review_status,
            verification_status=request.verification_status,
        )
        if request.save_as:
            payload["saved_search"] = database.save_search(
                case_id=request.case_id,
                name=request.save_as,
                keywords=keywords,
                limit=request.limit,
                sources=request.sources,
                metadata_filters=request.metadata_filters,
                review_status=request.review_status,
                verification_status=request.verification_status,
                created_by=resolve_request_reviewer(None) or "web-ui",
            )
        return payload
    except (CaseDatabaseError, KeywordPackError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def register_database_routes(router: APIRouter, store: RunJobStore, open_request_case_database: Callable[[str | Path], CaseDatabase]) -> None:
    """Review counts, import and search of a case DB."""

    @router.get("/api/runs/{run_id}/review-counts")
    def run_review_counts(run_id: str) -> dict[str, object]:
        """Read-only review tallies for the console tree and the report gate.

        Reads the run's canonical case DB (``rapidtriage-case.db``; the
        persisted run case, or ``run-<run_id>`` from ``/case-db/ensure``) and
        the case-review JSON without creating either.
        """
        return review_counts(store, run_id)


    @router.post("/api/case-db/import-run")
    def import_run_to_case_db(request: CaseDbImportRunRequest) -> dict[str, object]:
        summary, allowed = confined_run_summary(request.run_output)
        try:
            database = open_request_case_database(request.database)
            return database.import_run_output(
                summary, case_id=request.case_id, case_name=request.name, source_allowed=allowed,
                actor=resolve_request_reviewer(None) or "local-user",
            )
        except (CaseDatabaseError, SearchError, OSError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.post("/api/runs/{run_id}/case-db/ensure")
    def ensure_run_case_db(run_id: str, request: RunCaseDbEnsureRequest) -> dict[str, object]:
        return ensure_case_database(store, open_request_case_database, run_id, request)


    @router.post("/api/case-db/search")
    def search_case_db(request: CaseDbSearchRequest) -> dict[str, object]:
        return search_case_database(open_request_case_database, request)


def register_saved_search_routes(router: APIRouter, open_request_case_database: Callable[[str | Path], CaseDatabase]) -> None:
    """Saved searches of a case DB."""

    @router.post("/api/case-db/saved-searches")
    def save_case_db_search(request: CaseDbSavedSearchRequest) -> dict[str, object]:
        try:
            database = open_request_case_database(request.database)
            return database.save_search(
                case_id=request.case_id,
                name=request.name,
                keywords=request.keywords,
                limit=request.limit,
                sources=request.sources,
                metadata_filters=request.metadata_filters,
                review_status=request.review_status,
                verification_status=request.verification_status,
                created_by=resolve_request_reviewer(request.created_by) or "",
            )
        except CaseDatabaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.post("/api/case-db/saved-searches/list")
    def list_case_db_saved_searches(request: CaseDbSavedSearchListRequest) -> dict[str, object]:
        try:
            database = open_request_case_database(request.database)
            return {
                "command": "case-db.saved-searches",
                "database": str(Path(request.database).expanduser().resolve()),
                "case_id": request.case_id,
                "saved_searches": database.list_saved_searches(request.case_id),
            }
        except CaseDatabaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
