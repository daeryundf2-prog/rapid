"""Review mark routes of a case database."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query

from ....core.case_db import (
    TARGET_CARRIED_KEYS,
    CaseDatabase,
    CaseDatabaseError,
    ReviewConflictError,
    ReviewUndoVersionError,
)
from ....core.case_db.run_locator import RunLocatorIndex, canonical_run_case
from ....core.jobs import RunJobStore
from ..finished_runs import get_finished_job
from ..helpers import resolve_request_reviewer, run_output_dir_or_none
from ..models import (
    CaseDbReportExportRequest,
    CaseDbReviewBatchRequest,
    CaseDbReviewRequest,
)
from ..present_outputs import OUTPUTS_CHANGED, refuse_other_outputs, run_outputs_id
from ..routes_review_tools import apply_review_tag_batch
from ..run_review import (
    hidden_mark_versions,
    review_conflict_http_error,
    review_map_entries,
    split_batch_targets,
)


def resolve_run_locator_targets(
    located: Iterable[Mapping[str, str]],
    resolve: Callable[[str, str, str], tuple[str, str] | None],
) -> list[dict[str, str]]:
    """``{collection, kind?, locator}`` targets -> ``{target_type, target_id}`` by ``resolve``
    (``RunLocatorIndex.resolve``); any unresolved one is a 400 naming the first ten. The resolved
    target keeps its locator (the answer's ``targets`` tell the console which row became which
    mark) and its expectation (``expected_version`` / ``expected_updated_at``, F14)."""
    resolved: list[dict[str, str]] = []
    unresolved: list[str] = []
    for target in located:
        collection = target.get("collection") or target.get("source") or ""
        locator = target.get("locator") or target.get("pointer") or ""
        kind = target.get("kind") or ""
        hit = resolve(collection, locator, kind)
        if hit is None:
            unresolved.append(f"{collection}:{kind}:{locator}")
            continue
        entry = {"target_type": hit[0], "target_id": hit[1], "collection": collection, "kind": kind, "locator": locator}
        for key in TARGET_CARRIED_KEYS:
            if target.get(key) is not None:
                entry[key] = target[key]
        resolved.append(entry)
    if unresolved:
        raise HTTPException(
            status_code=400,
            detail=f"케이스 DB에 이 처리 작업 로케이터에 해당하는 행이 없습니다: {', '.join(unresolved[:10])}",
        )
    return resolved


def _resolve_run_locators(
    store: RunJobStore,
    database: CaseDatabase,
    case_id: str,
    run_id: str | None,
    located: list[dict[str, str]],
) -> list[dict[str, str]]:
    """``{collection, kind?, locator}`` targets -> case-DB ``{target_type, target_id}``."""
    if not run_id:
        raise HTTPException(status_code=400, detail="로케이터 대상에는 run_id가 필요합니다")
    job = get_finished_job(store, run_id)
    outputs = job.summary.get("outputs")
    with database.connect() as connection:
        index = RunLocatorIndex(
            connection,
            case_id,
            outputs if isinstance(outputs, dict) else {},
            output_dir=run_output_dir_or_none(job),
        )
        if index.evidence_source_id is not None and not index.confirmed and any(target["collection"].strip() != "analysis" for target in located):
            raise HTTPException(status_code=409, detail=OUTPUTS_CHANGED)
        return resolve_run_locator_targets(located, index.resolve)


def _mark_preserving_tags(
    database: CaseDatabase,
    request: CaseDbReviewBatchRequest,
    targets: list[dict[str, str]],
) -> dict[str, object]:
    """Console marks: omitted ``tags`` keep the row's tags; ``add_tags`` merges.

    The merge happens inside the batch's write transaction, so concurrent
    ``add_tags`` on one row keep every tag (R4); a conflict writes nothing (F14).
    """
    result = database.mark_reviews_batch(
        case_id=request.case_id,
        targets=targets,
        status=request.status,
        verification_status=request.verification_status,
        tags=request.tags,
        add_tags=request.add_tags,
        keep_tags=True,
        note=request.note,
        reviewer=resolve_request_reviewer(request.reviewer),
        assignee=request.assignee,
        priority=request.priority,
        due_at=request.due_at,
        include_in_report=request.include_in_report,
    )
    return {
        "command": "case-review-batch",
        "database": str(database.path),
        "case_id": request.case_id,
        "run_id": request.run_id,
        "updated_count": result["updated_count"],
        "targets": targets,
        "marks": result["marks"],
    }


def review_map(store: RunJobStore, run_id: str, *, limit: int, report: bool) -> dict[str, object]:
    """The review marks of the run's case DB with their run-output locators."""
    job = get_finished_job(store, run_id)
    database_path, case_id = canonical_run_case(job.summary, run_id)
    payload: dict[str, object] = {
        "command": "case-db.review-map",
        "run_id": run_id,
        "database": str(database_path),
        "case_id": case_id,
        # WHY: provenance: the first verdict makes the case DB; it has to name the files its row was read from, too.
        "outputs_id": run_outputs_id(job),
        "exists": database_path.is_file(),
        "marks": [],
        "truncated": False,
        "hidden": [],
        "hidden_truncated": False,
    }
    if not database_path.is_file():
        return payload
    outputs = job.summary.get("outputs")
    try:
        connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        try:
            located_outputs = outputs if isinstance(outputs, dict) else {}
            output_dir = run_output_dir_or_none(job)
            index = RunLocatorIndex(connection, case_id, located_outputs, output_dir=output_dir)
            payload["outputs_confirmed"] = index.confirmed
            marks, truncated = review_map_entries(
                connection, case_id, located_outputs, limit=limit, output_dir=output_dir, report=report, index=index
            )
            hidden, hidden_truncated = hidden_mark_versions(
                connection, case_id, limit=limit, index=index
            )
        finally:
            connection.close()
    except sqlite3.Error as exc:
        payload["error"] = str(exc)
        return payload
    payload["marks"] = marks
    payload["truncated"] = truncated
    payload["hidden"] = hidden
    payload["hidden_truncated"] = hidden_truncated
    return payload


def mark_review_batch(
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
    request: CaseDbReviewBatchRequest,
) -> dict[str, object]:
    """Apply one review-batch request: tags by id, console marks, or a plain batch."""
    try:
        if request.outputs_id and request.run_id:
            refuse_other_outputs(get_finished_job(store, request.run_id), request.outputs_id)
        database = open_request_case_database(request.database)
        targets, located = split_batch_targets(request.targets)
        if located:
            targets.extend(_resolve_run_locators(store, database, request.case_id, request.run_id, located))
        if request.tag_ids or request.remove_tag_ids or request.propagate_by_hash:
            return apply_review_tag_batch(database, request, targets)
        if request.run_id or request.add_tags:
            return _mark_preserving_tags(database, request, targets)
        return database.mark_reviews_batch(
            case_id=request.case_id,
            targets=targets,
            status=request.status,
            verification_status=request.verification_status,
            tags=request.tags,
            note=request.note,
            reviewer=resolve_request_reviewer(request.reviewer),
            assignee=request.assignee,
            priority=request.priority,
            due_at=request.due_at,
            include_in_report=request.include_in_report,
        )
    except ReviewConflictError as exc:
        raise review_conflict_http_error(exc) from exc
    except ReviewUndoVersionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except CaseDatabaseError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def register_review_routes(router: APIRouter, store: RunJobStore, open_request_case_database: Callable[[str | Path], CaseDatabase]) -> None:
    """Review marks of a case DB and their export."""

    @router.post("/api/case-db/review")
    def mark_case_db_review(request: CaseDbReviewRequest) -> dict[str, object]:
        try:
            database = open_request_case_database(request.database)
            return database.mark_review(
                case_id=request.case_id,
                target_type=request.target_type,
                target_id=request.target_id,
                status=request.status,
                verification_status=request.verification_status,
                tags=request.tags,
                note=request.note,
                reviewer=resolve_request_reviewer(request.reviewer),
                assignee=request.assignee,
                priority=request.priority,
                due_at=request.due_at,
                include_in_report=request.include_in_report,
                expected_updated_at=request.expected_updated_at,
                expected_version=request.expected_version,
            )
        except ReviewConflictError as exc:
            raise review_conflict_http_error(exc) from exc
        except CaseDatabaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.get("/api/runs/{run_id}/review-map")
    def run_review_map(run_id: str, limit: int = Query(5000, ge=1, le=50000), report: bool = False) -> dict[str, object]:
        """Every review mark of the run's canonical case with its run-output locator.

        Read-only (never creates the DB). The console overlays ``status``/
        ``tags``/``note`` on grid rows by ``collection|kind|locator`` and lists
        the marks on the review board. ``hidden`` gives the version tokens of
        marks the board leaves out (cleared or assignment-only), so a write to
        such a row still expects the version it saw (audit 2026-11-29 #6/#8).
        """
        return review_map(store, run_id, limit=limit, report=report)


    @router.post("/api/case-db/review-batch")
    def mark_case_db_reviews_batch(request: CaseDbReviewBatchRequest) -> dict[str, object]:
        """Marks on every target in one transaction. A target may carry ``expected_version`` (the
        mark's ``version`` from the review map or a write answer, ``0`` = no mark; the older
        ``expected_updated_at`` still works): when any stored mark changed since, the answer is 409
        with every conflict and nothing is written (F14). A Z write's ``undo_of_version`` must be
        the mark's current version, else 422 and nothing is written. Each answered mark carries
        its new ``version`` and the ``previous_version`` it replaced."""
        return mark_review_batch(store, open_request_case_database, request)


    @router.post("/api/case-db/report-export")
    def export_case_db_report_items(request: CaseDbReportExportRequest) -> dict[str, object]:
        try:
            database = open_request_case_database(request.database)
            return database.export_reviewed_items(
                case_id=request.case_id,
                include_all=request.include_all,
                max_items=request.max_items,
                include_case_memory=request.include_case_memory,
            )
        except CaseDatabaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
