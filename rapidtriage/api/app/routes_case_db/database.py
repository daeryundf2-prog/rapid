"""Routes that import and count a case database and save its searches."""

from __future__ import annotations

import json
import sqlite3
import threading
import weakref
from collections.abc import Callable, Mapping
from dataclasses import asdict
from pathlib import Path

from fastapi import APIRouter, HTTPException

from ....core.case import CaseBookmarkError
from ....core.case_db import ACTIVE_MARK_SQL, CaseDatabase, CaseDatabaseError
from ....core.case_db.earlier_decisions import earlier_targets
from ....core.case_db.given_case_id import stored_case_id
from ....core.case_db.run_attribution import run_is_imported
from ....core.case_db.run_case import find_run_case
from ....core.case_db.run_locator import RunLocatorIndex, canonical_run_case
from ....core.jobs import RunJobStore
from ....core.review_submission import present_case
from ....core.search import SearchError
from ....core.submission import bookmark_in_report
from ..finished_runs import get_finished_job
from ..helpers import (
    resolve_request_reviewer,
    run_source_filter,
    served_run_output_dir,
)
from ..models import (
    CaseDbSavedSearchListRequest,
    CaseDbSavedSearchRequest,
    RunCaseDbEnsureRequest,
)
from ..present_outputs import run_outputs_id


def _mark_counts(database_path: Path, case_id: str, outputs: object, output_dir: Path) -> tuple[dict[str, int], int, int]:
    """``(marks by status, marks in the report, cleared marks)``; all zero when the DB cannot be read."""
    by_status: dict[str, int] = {}
    in_report = 0
    cleared = 0
    try:
        connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
        try:
            connection.row_factory = sqlite3.Row
            # Cleared marks (back to defaults) stay in the DB for the audit
            # trail but are not review items: counted apart, never in by_status.
            present = RunLocatorIndex(connection, case_id, outputs if isinstance(outputs, dict) else {}, output_dir=output_dir).evidence_source_id
            # WHY: evidence: marks on earlier results are not on these rows; GET /api/runs/{id}/earlier-decisions counts them.
            apart = json.dumps([f"{kind}:{row_id}" for kind, row_id in earlier_targets(connection, case_id, present)])
            for status, include, active, count in connection.execute(
                f"SELECT status, include_in_report, {ACTIVE_MARK_SQL} AS active, COUNT(*) FROM review_mark "
                "WHERE case_id = ? AND target_type || ':' || target_id NOT IN (SELECT value FROM json_each(?)) "
                "GROUP BY status, include_in_report, active",
                (case_id, apart),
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


def _bookmark_counts(case_json: Path, summary: Mapping[str, object]) -> tuple[int, int]:
    """``(bookmarks, bookmarks in the report)`` of the case JSON; zero when it is missing or unreadable."""
    if not case_json.is_file():
        return 0, 0
    try:
        items = [item for item in present_case(case_json, summary)["bookmarks"] if isinstance(item, dict)]  # type: ignore[attr-defined]
    except (OSError, ValueError, CaseBookmarkError):
        return 0, 0
    return len(items), sum(1 for item in items if bookmark_in_report(item))


def review_counts(store: RunJobStore, run_id: str) -> dict[str, object]:
    """Review tallies of the run's case DB and case JSON."""
    job = get_finished_job(store, run_id)
    output_dir = served_run_output_dir(job)
    found = find_run_case(job.summary, run_id)
    database_path, case_id = found.database, found.case_id
    db_exists = database_path.is_file()
    by_status, db_include, cleared = _mark_counts(database_path, case_id, job.summary.get("outputs"), output_dir) if db_exists else ({}, 0, 0)
    bookmarks, bookmarks_in_report = _bookmark_counts(output_dir / "rapidtriage-case.json", job.summary)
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


def register_database_routes(router: APIRouter, store: RunJobStore, open_request_case_database: Callable[[str | Path], CaseDatabase]) -> None:
    """Review counts and import of a case DB."""

    @router.get("/api/runs/{run_id}/review-counts")
    def run_review_counts(run_id: str) -> dict[str, object]:
        """Read-only review tallies for the console tree and the report gate.

        Reads the run's canonical case DB (``rapidtriage-case.db``; the
        persisted run case, or ``run-<run_id>`` from ``/case-db/ensure``) and
        the case-review JSON without creating either.
        """
        return review_counts(store, run_id)


    @router.post("/api/runs/{run_id}/case-db/ensure")
    def ensure_run_case_db(run_id: str, request: RunCaseDbEnsureRequest) -> dict[str, object]:
        return ensure_case_database(store, open_request_case_database, run_id, request)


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
