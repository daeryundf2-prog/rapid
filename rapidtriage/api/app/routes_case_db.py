"""Case-database, case-catalog, and sample-case API routes."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from collections.abc import Callable, Iterable, Mapping
from contextlib import closing
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query

from ...core.audit import audit_path_for, write_audit_record
from ...core.case import (
    bulk_included_bookmarks,
    include_relevant_bookmarks,
    last_bulk_report_action,
    relevant_bookmark_left_out,
    save_case_payload,
    undo_bulk_included_bookmarks,
)
from ...core.case_catalog import (
    CaseCatalog,
    CaseCatalogError,
    default_case_catalog_path,
)
from ...core.case_db import (
    ACTIVE_MARK_SQL,
    TARGET_CARRIED_KEYS,
    BulkActionChangedError,
    CaseDatabase,
    CaseDatabaseError,
    RelevantCountChangedError,
    ReviewConflictError,
    ReviewUndoVersionError,
)
from ...core.case_db.run_locator import (
    RunLocatorIndex,
    canonical_run_case,
)
from ...core.case_json_store import (
    CaseJsonLinkError,
    CaseJsonRecoveryError,
    end_case_json_write,
    save_case_json_pending_commit,
    settle_pending_case_json_write,
)
from ...core.jobs import RunJobStore
from ...core.keyword_packs import (
    KeywordPackError,
    resolve_keyword_packs,
)
from ...core.local_paths import ANALYSIS_OUTPUT_ROOTS_ENV, configured_root_entries
from ...core.run import RunModeError
from ...core.sample_case import (
    DEFAULT_SAMPLE_DIR,
    SampleCaseError,
    run_sample_workflow,
)
from ...core.search import (
    SearchError,
    load_run_summary,
)
from ...core.submission import REPORT_MAX_ITEMS, bookmark_in_report
from .case_json_writes import case_json_write_lock, recorded_actor
from .case_workspace import checked_output_path, checked_run_summary_path
from .helpers import (
    CASE_JSON_LINK_DETAIL,
    default_case_path,
    failure_detail,
    get_job,
    resolve_request_reviewer,
    run_not_finished_message,
    run_output_dir_or_none,
    run_source_filter,
    served_run_output_dir,
    server_actor,
    summary_with_allowed_outputs,
)
from .models import (
    CaseCatalogAddRunRequest,
    CaseDbImportRunRequest,
    CaseDbReportExportRequest,
    CaseDbReviewBatchRequest,
    CaseDbReviewRequest,
    CaseDbSavedSearchListRequest,
    CaseDbSavedSearchRequest,
    CaseDbSearchRequest,
    ReportIncludeRelevantRequest,
    ReportIncludeUndoRequest,
    RunCaseDbEnsureRequest,
    SampleCaseRunRequest,
)
from .routes_review_tools import apply_review_tag_batch
from .run_review import (
    hidden_mark_versions,
    mark_id_window,
    report_summary,
    review_conflict_http_error,
    review_map_entries,
    split_batch_targets,
)
from .runops import load_case_payload_or_empty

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


def build_case_db_router(
    store: RunJobStore,
    open_request_case_database: Callable[[str | Path], CaseDatabase],
    resolve_request_catalog_path: Callable[[str | Path], Path],
) -> APIRouter:
    router = APIRouter()

    @router.post("/api/sample-case/run", status_code=201)
    def run_sample_case(request: SampleCaseRunRequest) -> dict[str, object]:
        # The sample folder is output: under the output roots, never in evidence
        # (422). With the output roots set the default is the first one's sample
        # folder. ``overwrite`` only ever replaces an earlier sample folder.
        output_roots = configured_root_entries(ANALYSIS_OUTPUT_ROOTS_ENV)
        if request.output_dir:
            output_dir = Path(checked_output_path(request.output_dir, label="샘플 출력 폴더"))
        elif output_roots:
            output_dir = Path(checked_output_path(os.path.join(output_roots[0], DEFAULT_SAMPLE_DIR), label="샘플 출력 폴더"))
        else:
            output_dir = Path.home() / ".rapidtriage" / "sample-case"
        try:
            sample_payload = run_sample_workflow(
                output_dir,
                mode=request.mode,
                overwrite=request.overwrite,
                read_only=request.read_only,
            )
            job = store.import_completed_run(Path(str(sample_payload["run"]["output_dir"])), owner=server_actor())
            return {
                "command": "sample-case.run",
                "sample": sample_payload,
                "run": job.to_dict(include_summary=True),
            }
        except (SampleCaseError, RunModeError, OSError, json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.get("/api/runs/{run_id}/review-counts")
    def run_review_counts(run_id: str) -> dict[str, object]:
        """Read-only review tallies for the console tree and the report gate.

        Reads the run's canonical case DB (``rapidtriage-case.db``; the
        persisted run case, or ``run-<run_id>`` from ``/case-db/ensure``) and
        the case-review JSON without creating either. Like the report summary, a case DB that
        cannot be read is 503 and a damaged case.json 409, never a zero that reads as "no verdicts".
        """
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        database_path, case_id = canonical_run_case(job.summary, run_id)
        by_status: dict[str, int] = {}
        db_include = 0
        cleared = 0
        db_exists = database_path.is_file()
        if db_exists:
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
                            db_include += int(count)
                finally:
                    connection.close()
            except sqlite3.Error as exc:
                raise HTTPException(
                    status_code=503, detail=failure_detail(exc, "판정 목록을 읽지 못했습니다.", route="review-counts")
                ) from exc
        try:
            case_payload = load_case_payload_or_empty(default_case_path(store, run_id))
        except OSError as exc:
            raise HTTPException(
                status_code=503, detail=failure_detail(exc, "사례 파일을 읽지 못했습니다.", route="review-counts")
            ) from exc
        items = case_payload.get("bookmarks")
        bookmark_items = [item for item in items if isinstance(item, Mapping)] if isinstance(items, list) else []
        bookmarks = len(bookmark_items)
        bookmarks_in_report = sum(1 for item in bookmark_items if bookmark_in_report(item))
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
            "report_max_items": REPORT_MAX_ITEMS,
        }


    @router.get("/api/runs/{run_id}/report-summary")
    def run_report_summary(run_id: str, preview: int = Query(200, ge=0, le=500)) -> dict[str, object]:
        """The 보고 page in one read: checklist tallies, the export cap and the first report items.

        Read-only (never creates the case DB). Unlike the review board it does not load every
        mark: only ``preview`` included rows are looked up. A case DB that cannot be read is 503
        and a damaged case.json 409, never a zero that reads as "nothing to report".
        """
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        database_path, case_id = canonical_run_case(job.summary, run_id)
        case_payload = load_case_payload_or_empty(default_case_path(store, run_id))
        raw_bookmarks = case_payload.get("bookmarks")
        bookmarks = [item for item in raw_bookmarks if isinstance(item, Mapping)] if isinstance(raw_bookmarks, list) else []
        outputs = job.summary.get("outputs")
        located_outputs = outputs if isinstance(outputs, dict) else {}
        output_dir = run_output_dir_or_none(job)
        try:
            if not database_path.is_file():
                summary = report_summary(None, case_id, located_outputs, bookmarks, preview=preview, output_dir=output_dir)
            else:
                with closing(sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)) as connection:
                    connection.row_factory = sqlite3.Row
                    summary = report_summary(
                        connection, case_id, located_outputs, bookmarks, preview=preview, output_dir=output_dir
                    )
        except sqlite3.Error as exc:
            raise HTTPException(
                status_code=503, detail=failure_detail(exc, "판정 목록을 읽지 못했습니다.", route="report-summary")
            ) from exc
        return {
            "command": "case-db.report-summary",
            "run_id": run_id,
            "database": str(database_path),
            "case_id": case_id,
            "exists": database_path.is_file(),
            **summary,
        }


    def _case_json_or_503(case_path: Path) -> dict[str, object]:
        """The run's case.json for a bulk report write; unreadable is 503 (a damaged file stays 409)."""
        try:
            return load_case_payload_or_empty(case_path)
        except OSError as exc:
            raise HTTPException(
                status_code=503,
                detail=failure_detail(exc, "case.json을 읽지 못해 아무것도 바꾸지 않았습니다.", route="case-json-read"),
            ) from exc

    def _bulk_report_write(write: Callable[[], int]) -> int:
        """Run a bulk report-inclusion write; a store that cannot be written is 503 and nothing changed."""
        try:
            return write()
        except RelevantCountChangedError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "relevant-count-changed",
                    "message": str(exc),
                    "expected": exc.expected,
                    "current": exc.current,
                },
            ) from exc
        except BulkActionChangedError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "bulk-action-changed", "message": str(exc), "changed": exc.changed},
            ) from exc
        except sqlite3.Error as exc:
            raise HTTPException(
                status_code=503,
                detail=failure_detail(exc, "판정 목록에 쓰지 못해 아무것도 바꾸지 않았습니다.", route="bulk-report-write"),
            ) from exc
        except CaseJsonLinkError as exc:
            raise HTTPException(status_code=409, detail=CASE_JSON_LINK_DETAIL) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=503,
                detail=failure_detail(
                    exc, "case.json 북마크를 저장하지 못해 아무것도 바꾸지 않았습니다.", route="bulk-report-write"
                ),
            ) from exc
        except CaseDatabaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    def _save_bulk_bookmarks(
        case_path: Path,
        payload: dict[str, object],
        *,
        action: str,
        count: int,
        actor: str,
        commit: tuple[Path, str] | None,
    ) -> None:
        """Save case.json and its audit receipt; ``commit`` = (case DB, token) when a DB transaction commits them.

        Then the files as they were are kept in a pending record first (``case_json_store``), so a
        DB commit that fails or never happens puts them back.
        """
        if commit is None:
            save_case_payload(case_path, payload)
        else:
            save_case_json_pending_commit(case_path, payload, database=commit[0], token=commit[1])
        write_audit_record(
            audit_path_for(case_path),
            command="case",
            options={"action": action, "bookmarks": count, "actor": actor},
            output_files=[("case-json", case_path)],
        )

    def _two_step_write(case_path: Path, action_id: str, write: Callable[[], int]) -> int:
        """Run a case DB write that also saves case.json (``before_commit``); a failed one leaves both as they were.

        A failure settles the pending record at once: the DB did not commit, so case.json and its
        audit receipt are put back and the error stands ("nothing changed" is then true). If they
        cannot be put back now, or the DB did commit, the answer says so (503 / 500 with ``action_id``);
        until the next write settles the record, a read of case.json answers what the DB committed.
        """
        try:
            marks = write()
        except BaseException as failure:
            try:
                outcome = settle_pending_case_json_write(case_path)
            except CaseJsonRecoveryError as exc:
                raise HTTPException(
                    status_code=503,
                    detail={
                        "code": "case-json-recovery-pending",
                        "message": failure_detail(
                            exc,
                            "판정 목록 저장이 실패했고 case.json을 아직 되돌리지 못했습니다. 읽을 때는 판정 목록에 "
                            "저장된 상태를 보여 주고, 다음에 case.json에 쓸 때 판정 목록에 맞춰 되돌립니다.",
                            route="bulk-report-recovery",
                        ),
                        "action_id": action_id,
                    },
                ) from failure
            if outcome == "rejected":
                raise HTTPException(
                    status_code=503,
                    detail={
                        "code": "case-json-recovery-rejected",
                        "message": failure_detail(
                            failure,
                            "판정 목록 저장이 실패했고 case.json을 되돌리지 못했습니다. 되돌릴 기록이 이 case.json과 "
                            "맞지 않아 case.json 옆에 따로 두었습니다.",
                            route="bulk-report-recovery",
                        ),
                        "action_id": action_id,
                    },
                ) from failure
            if outcome == "kept":
                raise HTTPException(
                    status_code=500,
                    detail={
                        "code": "bulk-write-committed",
                        "message": failure_detail(
                            failure,
                            "저장은 끝났지만 마무리 중 오류가 났습니다. 화면을 새로 고쳐 확인하세요.",
                            route="bulk-report-write",
                        ),
                        "action_id": action_id,
                    },
                ) from failure
            raise
        end_case_json_write(case_path)
        return marks

    @router.post("/api/runs/{run_id}/report-include-relevant")
    def include_relevant_in_report(run_id: str, request: ReportIncludeRelevantRequest) -> dict[str, object]:
        """'관련 있음 N건 보고서에 포함' as one server write, answered with the count written.

        Every 관련 있음 case-DB mark and case.json bookmark left out of the report goes into it.
        ``expected_count`` is the N the examiner saw (report-summary ``relevant_left_out``): another
        count at write time is 409 and nothing is written. The marks are written in one DB
        transaction that commits only after case.json was saved, so a failed save changes neither.
        ``action_id`` names the write for ``report-include-relevant/undo``.
        """
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        database_path, case_id = canonical_run_case(job.summary, run_id)
        case_path = default_case_path(store, run_id)
        reviewer = resolve_request_reviewer(request.reviewer)
        actor = recorded_actor()
        action_id = uuid.uuid4().hex
        commit_token = uuid.uuid4().hex
        with case_json_write_lock(case_path):
            payload = _case_json_or_503(case_path)
            raw_bookmarks = payload.get("bookmarks")
            bookmarks = sum(
                1
                for item in (raw_bookmarks if isinstance(raw_bookmarks, list) else [])
                if isinstance(item, Mapping) and relevant_bookmark_left_out(item)
            )

            def save_bookmarks(commit: tuple[Path, str] | None) -> None:
                if include_relevant_bookmarks(payload, actor=actor, action_id=action_id):
                    _save_bulk_bookmarks(
                        case_path,
                        payload,
                        action="include-relevant-in-report",
                        count=bookmarks,
                        actor=actor,
                        commit=commit,
                    )

            def write_marks() -> int:
                try:
                    return open_request_case_database(database_path).include_relevant_in_report(
                        case_id,
                        reviewer=reviewer,
                        action_id=action_id,
                        expected_count=request.expected_count - bookmarks,
                        before_commit=lambda: save_bookmarks((database_path, commit_token)),
                        commit_token=commit_token,
                    )
                except RelevantCountChangedError as exc:
                    raise RelevantCountChangedError(request.expected_count, exc.current + bookmarks) from exc

            def write() -> int:
                if not database_path.is_file():
                    if bookmarks != request.expected_count:
                        raise RelevantCountChangedError(request.expected_count, bookmarks)
                    save_bookmarks(None)
                    return 0
                return _two_step_write(case_path, action_id, write_marks)

            marks = _bulk_report_write(write)
        return {
            "command": "case-db.report-include-relevant",
            "run_id": run_id,
            "case_id": case_id,
            "updated_count": marks + bookmarks,
            "marks": marks,
            "bookmarks": bookmarks,
            "action_id": action_id,
        }

    @router.get("/api/runs/{run_id}/report-include-relevant/last")
    def last_include_relevant_in_report(run_id: str) -> dict[str, object]:
        """The run's newest '관련 있음 N건 보고서에 포함' write while its one-click undo would still succeed.

        WHY: the console offers that undo after a reload or a visit to another page, not only right
        after the write. ``action`` is ``null`` when there is none, it was undone, or any of its marks
        or bookmarks changed since (the undo would be refused). ``count`` is what the undo takes back.
        """
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        database_path, case_id = canonical_run_case(job.summary, run_id)
        payload = _case_json_or_503(default_case_path(store, run_id))
        answer: dict[str, object] = {
            "command": "case-db.report-include-relevant-last",
            "run_id": run_id,
            "case_id": case_id,
            "action": None,
        }
        marks = changed = 0
        created_at: str | None = None
        if database_path.is_file():
            try:
                logged = open_request_case_database(database_path).last_report_bulk_include(case_id)
            except sqlite3.Error as exc:
                raise HTTPException(
                    status_code=503, detail=failure_detail(exc, "판정 목록을 읽지 못했습니다.", route="report-include-last")
                ) from exc
            if logged is None:
                return answer
            action_id = str(logged["action_id"])
            marks, changed, created_at = int(logged["marks"]), int(logged["changed"]), str(logged["created_at"])
        else:
            found = last_bulk_report_action(payload)
            if found is None:
                return answer
            action_id = found
        included, bookmarks_changed = bulk_included_bookmarks(payload, action_id)
        if changed or bookmarks_changed or not marks + len(included):
            return answer
        answer["action"] = {
            "action_id": action_id,
            "count": marks + len(included),
            "marks": marks,
            "bookmarks": len(included),
            "created_at": created_at,
        }
        return answer

    @router.post("/api/runs/{run_id}/report-include-relevant/undo")
    def undo_include_relevant_in_report(run_id: str, request: ReportIncludeUndoRequest) -> dict[str, object]:
        """Take back one '관련 있음 N건 보고서에 포함' write (its ``action_id``): its marks and bookmarks leave the report.

        Only when none of them changed since: else 409 (``bulk-action-changed``) and nothing is
        written; a second undo of the same write is refused the same way. An unknown ``action_id``
        is 404. Like the write, the marks commit only after case.json was saved.
        """
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        database_path, case_id = canonical_run_case(job.summary, run_id)
        case_path = default_case_path(store, run_id)
        reviewer = resolve_request_reviewer(request.reviewer)
        actor = recorded_actor()
        commit_token = uuid.uuid4().hex
        with case_json_write_lock(case_path):
            payload = _case_json_or_503(case_path)
            included, changed = bulk_included_bookmarks(payload, request.action_id)

            def save_bookmarks(commit: tuple[Path, str] | None) -> None:
                if undo_bulk_included_bookmarks(payload, included, actor=actor, action_id=request.action_id):
                    _save_bulk_bookmarks(
                        case_path,
                        payload,
                        action="undo-include-relevant-in-report",
                        count=len(included),
                        actor=actor,
                        commit=commit,
                    )

            def write_marks() -> int:
                return open_request_case_database(database_path).undo_report_bulk_include(
                    case_id,
                    reviewer=reviewer,
                    action_id=request.action_id,
                    before_commit=lambda: save_bookmarks((database_path, commit_token)),
                    commit_token=commit_token,
                )

            def write() -> int:
                if changed:
                    raise BulkActionChangedError(changed)
                if not database_path.is_file():
                    save_bookmarks(None)
                    return 0
                return _two_step_write(case_path, request.action_id, write_marks)

            marks = _bulk_report_write(write)
        if not marks and not included:
            raise HTTPException(status_code=404, detail="되돌릴 일괄 포함을 찾지 못했습니다.")
        return {
            "command": "case-db.report-include-relevant-undo",
            "run_id": run_id,
            "case_id": case_id,
            "updated_count": marks + len(included),
            "marks": marks,
            "bookmarks": len(included),
            "action_id": request.action_id,
        }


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
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        output_dir = served_run_output_dir(job)
        default_database, default_case_id = canonical_run_case(job.summary, run_id)
        database_path = Path(request.database).expanduser().resolve() if request.database else default_database
        case_id = request.case_id or (default_case_id if not request.database else f"run-{run_id}")
        case_name = request.name or f"rapidtriage run {run_id}"
        try:
            database = open_request_case_database(database_path)
            storage = database.case_storage_summary(case_id)
            already_imported = bool(storage["exists"]) and int(storage["summary"].get("evidence_source_count") or 0) > 0
            import_result = None
            if not already_imported:
                import_result = database.import_run_output(
                    output_dir, case_id=case_id, case_name=case_name, api_run_id=run_id,
                    source_allowed=run_source_filter(job.summary),
                    actor=resolve_request_reviewer(None) or "local-user",
                )
                storage = database.case_storage_summary(case_id)
            return {
                "command": "case-db.ensure-run",
                "run_id": run_id,
                "run_output": str(output_dir),
                "database": str(database_path),
                "case_id": case_id,
                "case_name": case_name,
                "imported": not already_imported,
                "import_result": import_result,
                "storage": storage,
            }
        except (CaseDatabaseError, SearchError, OSError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.post("/api/case-db/search")
    def search_case_db(request: CaseDbSearchRequest) -> dict[str, object]:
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


    def _resolve_run_locators(
        database: CaseDatabase,
        case_id: str,
        run_id: str | None,
        located: list[dict[str, str]],
    ) -> list[dict[str, str]]:
        """``{collection, kind?, locator}`` targets -> case-DB ``{target_type, target_id}``."""
        if not run_id:
            raise HTTPException(status_code=400, detail="로케이터 대상에는 run_id가 필요합니다")
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        outputs = job.summary.get("outputs")
        with database.connect() as connection:
            index = RunLocatorIndex(
                connection,
                case_id,
                outputs if isinstance(outputs, dict) else {},
                output_dir=run_output_dir_or_none(job),
            )
            return resolve_run_locator_targets(located, index.resolve)


    @router.get("/api/runs/{run_id}/review-map")
    def run_review_map(
        run_id: str,
        limit: int = Query(5000, ge=1, le=50000),
        report: bool = False,
        after: int | None = Query(None, ge=0),
    ) -> dict[str, object]:
        """Every review mark of the run's canonical case with its run-output locator.

        Read-only (never creates the DB). The console overlays ``status``/
        ``tags``/``note`` on grid rows by ``collection|kind|locator`` and lists
        the marks on the review board. ``hidden`` gives the version tokens of
        marks the board leaves out (cleared or assignment-only), so a write to
        such a row still expects the version it saw (audit 2026-11-29 #6/#8).

        With ``after`` (``0`` for the first page) the answer is one page of at most ``limit`` marks
        by row id, active ones in ``marks`` and the rest in ``hidden``, never ``truncated``;
        ``next_after`` is the ``after`` of the next page, ``null`` on the last. Paging has no
        total cap: a case with more than 50,000 marks loads in full.
        """
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        database_path, case_id = canonical_run_case(job.summary, run_id)
        payload: dict[str, object] = {
            "command": "case-db.review-map",
            "run_id": run_id,
            # WHY: the board never reopens the case DB by path, so the evidence store's absolute path stays on the server.
            "case_id": case_id,
            "exists": database_path.is_file(),
            "marks": [],
            "truncated": False,
            "hidden": [],
            "hidden_truncated": False,
            "next_after": None,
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
                id_range = None
                if after is not None:
                    # WHY: one SQLite read transaction, so the page's active and hidden halves are the same moment.
                    connection.execute("BEGIN")
                    id_range, payload["next_after"] = mark_id_window(connection, case_id, after=after, limit=limit)
                marks, truncated = review_map_entries(
                    connection, case_id, located_outputs, limit=limit, output_dir=output_dir, report=report,
                    id_range=id_range,
                )
                hidden, hidden_truncated = hidden_mark_versions(
                    connection, case_id, located_outputs, limit=limit, output_dir=output_dir, id_range=id_range
                )
            finally:
                connection.close()
        except sqlite3.Error as exc:
            # WHY: an unreadable verdict list is not an empty one; a 200 with no marks read as "nothing reviewed yet".
            raise HTTPException(
                status_code=503, detail=failure_detail(exc, "판정 목록을 읽지 못했습니다.", route="review-map")
            ) from exc
        payload["marks"] = marks
        payload["truncated"] = truncated
        payload["hidden"] = hidden
        payload["hidden_truncated"] = hidden_truncated
        return payload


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


    @router.post("/api/case-db/review-batch")
    def mark_case_db_reviews_batch(request: CaseDbReviewBatchRequest) -> dict[str, object]:
        """Marks on every target in one transaction. A target may carry ``expected_version`` (the
        mark's ``version`` from the review map or a write answer, ``0`` = no mark; the older
        ``expected_updated_at`` still works): when any stored mark changed since, the answer is 409
        with every conflict and nothing is written (F14). A Z write's ``undo_of_version`` must be
        the mark's current version, else 422 and nothing is written. Each answered mark carries
        its new ``version`` and the ``previous_version`` it replaced."""
        try:
            database = open_request_case_database(request.database)
            targets, located = split_batch_targets(request.targets)
            if located:
                targets.extend(_resolve_run_locators(database, request.case_id, request.run_id, located))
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


    @router.get("/api/case-catalog")
    def list_case_catalog(catalog: str | None = Query(None)) -> dict[str, object]:
        try:
            catalog_path = resolve_request_catalog_path(catalog or default_case_catalog_path())
            case_catalog = CaseCatalog(catalog_path)
            return {"catalog": str(case_catalog.path), "cases": case_catalog.list_cases()}
        except CaseCatalogError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.post("/api/case-catalog/add-run")
    def add_case_catalog_run(request: CaseCatalogAddRunRequest) -> dict[str, object]:
        try:
            catalog_path = resolve_request_catalog_path(request.catalog or default_case_catalog_path())
            summary, _allowed = confined_run_summary(request.run_output)
            case_catalog = CaseCatalog(catalog_path)
            case = case_catalog.add_run(
                run_output=summary,
                case_id=request.case_id,
                name=request.name,
                description=request.description,
                examiner=request.examiner,
                organization=request.organization,
            )
            return {"catalog": str(case_catalog.path), "case": case}
        except CaseCatalogError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    return router
