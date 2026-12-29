"""Run case, bookmark, and report-deliverable API routes."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import weakref
from pathlib import Path

from fastapi import APIRouter, Body, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    Response,
)

from ...core import telemetry
from ...core.artifact_export import (
    ARTIFACT_EXPORT_MANIFEST_NAME,
    artifact_export_is_whole,
)
from ...core.audit import (
    audit_path_for,
    keep_previous_version,
    staged_files,
    write_audit_record,
)
from ...core.bundle import BundleError, build_submission_bundle
from ...core.case import (
    CaseBookmarkError,
    CaseJsonBusyError,
    case_json_lock,
    create_or_update_case_payload,
    load_case_payload,
    save_case_payload,
)
from ...core.case_report import (
    REVIEW_RECORDS_NAME,
    REVIEW_RECORDS_SCOPE,
    case_report_export_paths,
    report_templates,
    write_case_report_exports,
)
from ...core.hash_cache import hash_stream
from ...core.jobs import RunJobStore
from ...core.local_paths import names_remote_or_device
from ...core.moved_run import evidence_locator
from ...core.report_run_record import load_run_audit
from ...core.review_submission import split_earlier
from ...core.submission import REPORT_MAX_ITEMS, bookmarks_here
from .analyses import ACTIVE_STATUSES, ANALYSIS_RUNNER, public_state, run_scope
from .analysis_kinds import ARTIFACT_EXPORT_KIND
from .case_workspace import CaseWorkspace
from .finished_runs import get_finished_job
from .helpers import (
    allowed_source_roots,
    default_artifact_export_path,
    default_case_path,
    default_case_report_path,
    default_reviewer_bundle_dir_path,
    default_run_validation_package_path,
    default_submission_manifest_path,
    get_job,
    get_output_path,
    resolve_request_reviewer,
    served_run_output_dir,
)
from .models import (
    BookmarkCreateRequest,
    CaseReportCreateRequest,
    ReviewerBundleCreateRequest,
)
from .previews import (
    write_json_file,
)
from .report_download import verified_case_report_response
from .row_conditions import parse_tz
from .runops import (
    build_run_case_report,
    build_run_submission_manifest,
    build_run_validation_package,
    linked_case,
    load_run_review_payload,
    write_case_report_audit,
    write_run_validation_package_audit,
    write_submission_audit,
)
from .search import (
    normalize_bookmark_source,
    normalize_bookmark_tags,
)

#: One run's report and reviewer-bundle generation (which first moves or copies the current
#: deliverable into its history folder) runs one at a time: two examiners generating at once
#: would otherwise move the folder the other is writing (one server process). Other runs are not
#: blocked; a lock lives while a request holds it.
_RUN_DELIVERABLE_LOCKS: weakref.WeakValueDictionary[str, threading.Lock] = weakref.WeakValueDictionary()
_RUN_DELIVERABLE_LOCKS_GUARD = threading.Lock()
#: Earlier deliverables are kept here (one ``<UTC time>/`` folder per replaced version).
CASE_REPORT_HISTORY_DIR = "rapidtriage-case-report-history"
REVIEWER_BUNDLE_HISTORY_DIR = "rapidtriage-reviewer-bundle-history"
REVIEW_HASH_MAX_BYTES = 100 * 1024 * 1024
"""The largest file of which a new verdict keeps the digest; the report compares a larger one by its size."""
ARTIFACT_EXPORT_HISTORY_DIR = "rapidtriage-artifact-export-history"
EXPORT_NOT_READY_MESSAGE = "아티팩트 내보내기가 아직 준비되지 않았습니다. POST로 작업을 시작하고 상태를 확인하세요"
EXPORT_CONFLICT_MESSAGE = "아티팩트 내보내기 파일이 해시 목록과 맞지 않습니다. 내보내기를 다시 만드세요"


def recorded_actor() -> str:
    """Who a report, bundle or bookmark write is recorded under (the server's actor, GAP-5)."""
    return resolve_request_reviewer(None) or "local-user"


def run_deliverable_lock(run_id: str) -> threading.Lock:
    """The lock serializing ``run_id``'s case report and reviewer bundle writes."""
    with _RUN_DELIVERABLE_LOCKS_GUARD:
        lock = _RUN_DELIVERABLE_LOCKS.get(run_id)
        if lock is None:
            lock = threading.Lock()
            _RUN_DELIVERABLE_LOCKS[run_id] = lock
        return lock


def _write_run_validation_package(store: RunJobStore, run_id: str) -> tuple[Path, dict[str, object]]:
    package_path = default_run_validation_package_path(store, run_id)
    package = build_run_validation_package(store, run_id)
    # WHY: the download reads this file under the same lock, so it never serves a half-written evidence package.
    with run_deliverable_lock(run_id):
        write_json_file(package_path, package)
        write_run_validation_package_audit(store, run_id, package_path)
    return package_path, package


def _build_reviewer_bundle(
    store: RunJobStore, run_id: str, workspace: CaseWorkspace, *, include_all: bool, max_items: int, title: str | None
) -> dict[str, object]:
    """Reviewer bundle of the run's review payload (case JSON + case-DB review marks).

    The caller holds :func:`run_deliverable_lock`. 409 with the reason when nothing is
    marked for the report or a marked item cannot be carried (the Korean list names each
    one). The server's actor is recorded as ``generated_by``; a bundle it replaces moves
    to the history folder."""
    job = get_finished_job(store, run_id)
    case_payload = load_run_review_payload(store, run_id)
    if not include_all and not any(
        isinstance(item, dict) and isinstance(item.get("review"), dict) and item["review"].get("include_in_report")
        for item in case_payload.get("bookmarks") or []
    ):
        raise HTTPException(
            status_code=409,
            detail="보고서 포함으로 지정된 검토 항목이 없어 리뷰어 번들을 만들지 않았습니다. 항목을 북마크하거나 검토 표시에서 보고서 포함을 지정하세요.",
        )
    bundle_dir = default_reviewer_bundle_dir_path(store, run_id)
    linked = linked_case(workspace.intake, run_id, job.summary, served_run_output_dir(job))
    try:
        return build_submission_bundle(
            case_json=default_case_path(store, run_id),
            case_payload=case_payload,
            output_dir=bundle_dir,
            allowed_roots=allowed_source_roots(job.summary, job=job),
            include_all=include_all,
            max_items=max_items,
            title=title,
            generated_by=recorded_actor(),
            history_dir=bundle_dir.with_name(REVIEWER_BUNDLE_HISTORY_DIR),
            run_summary=job.summary,
            run_audit=load_run_audit(served_run_output_dir(job)),
            report_details=linked.details,
            intake_evidence=linked.evidence,
            acquisitions=linked.acquisitions,
        )
    except BundleError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (CaseBookmarkError, OSError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _keep_report(report: Path, manifest: Path, *, manifest_only: bool = False) -> Path | None:
    """Preserve a report with the manifest identified by its receipt, even across a separate download."""
    history = report.with_name(CASE_REPORT_HISTORY_DIR)
    receipt = audit_path_for(report)
    files = [receipt, report.with_name(REVIEW_RECORDS_NAME), *case_report_export_paths(report).values()]
    try:
        audit = receipt.read_bytes()
        inputs = json.loads(audit)["provenance"]["input_files"]
        digest, = (row["sha256"] for row in inputs if row["label"] == "submission-manifest")
        if manifest.is_file() and hashlib.sha256(manifest.read_bytes()).hexdigest() == digest:
            files.append(manifest)
            outputs = json.loads(audit_path_for(manifest).read_bytes())["integrity"]["generated_outputs"]
            if [row["sha256"] for row in outputs] == [digest]:
                files.append(audit_path_for(manifest))
        elif manifest_only:
            return None
        elif history.is_dir():
            previous = max((folder for folder in history.iterdir() if folder.is_dir()), default=None)
            if previous and (previous / receipt.name).read_bytes() == audit and hashlib.sha256(
                (previous / manifest.name).read_bytes()
            ).hexdigest() == digest:
                return previous
    except (FileNotFoundError, KeyError, TypeError, ValueError):
        if manifest_only and manifest not in files:
            return None
    return keep_previous_version(files, history)


def _publish_report(store, run_id, request, draft, report_path: Path, actor: str):
    """Stage all files of a generation under the deliverable lock, including both audit receipts."""
    exports = case_report_export_paths(report_path)
    manifest = default_submission_manifest_path(store, run_id)
    targets = [manifest, manifest.with_name(REVIEW_RECORDS_NAME), audit_path_for(manifest),
               audit_path_for(report_path), *exports.values()]
    with staged_files(targets) as staged:
        listed, records, submission_audit, report_audit = staged[:4]
        report = listed.with_name(report_path.name)
        write_json_file(listed, draft.manifest)
        write_json_file(records, {"scope": REVIEW_RECORDS_SCOPE, **draft.records})
        write_case_report_exports(draft.markdown, report, generated_by=actor, published_path=report_path)
        write_submission_audit(store, run_id, listed, include_all=request.include_all, max_items=request.max_items)
        write_case_report_audit(store, run_id, report, request, generated_by=actor)
        # WHY: The receipt identifies the delivered paths even though the staged bytes supply the digest.
        names = {str(src.resolve()): str(dst) for src, dst in zip(staged, targets, strict=True)}
        for receipt in (submission_audit, report_audit):
            audit = json.loads(receipt.read_text(encoding="utf-8"))
            for row in audit["provenance"]["input_files"] + audit["integrity"]["generated_outputs"]:
                row["path"] = names.get(row["path"], row["path"])
            write_json_file(receipt, audit)
        previous = _keep_report(report_path, manifest)
    return {key: str(path) for key, path in exports.items()}, previous


def generate_case_report(
    store: RunJobStore, run_id: str, request: CaseReportCreateRequest, workspace: CaseWorkspace
) -> dict[str, object]:
    """Write the case report in every format, keeping the one it replaces as a version."""
    started = time.perf_counter()
    snapshot = workspace.intake.get_snapshot(run_id) if telemetry.is_recording() else None
    case_id = str(snapshot["case_id"]) if snapshot is not None else None
    # One generation writes md, html, docx and pdf together: recorded once as ``md``.
    props: dict[str, object] = {"format": "md", "status": "error"}
    try:
        report_path = default_case_report_path(store, run_id)
        generated_by = recorded_actor()
        with run_deliverable_lock(run_id):
            draft = build_run_case_report(store, run_id, request, workspace.intake)
            exports, previous = _publish_report(store, run_id, request, draft, report_path, generated_by)
            props.update(status="ok", tagged_row_count=draft.tagged_rows)
    finally:
        props["duration_ms"] = int((time.perf_counter() - started) * 1000)
        telemetry.record("case_report_created", props, run_id=run_id, case_id=case_id)
    return {
        "report_path": str(report_path),
        "exports": exports,
        "audit": str(audit_path_for(report_path)),
        "generated_by": generated_by,
        "previous_version": str(previous) if previous else None,
        "markdown": draft.markdown,
    }


def case_report_file(store: RunJobStore, run_id: str, format_name: str, workspace: CaseWorkspace) -> FileResponse:
    """The case report in one format, generated first when the run has none."""
    normalized = format_name.lower()
    media_types = {
        "md": "text/markdown",
        "html": "text/html",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "pdf": "application/pdf",
        "manifest": "application/json",
    }
    if normalized not in media_types:
        raise HTTPException(status_code=404, detail="unsupported case report format")
    report_path = default_case_report_path(store, run_id)
    export_paths = case_report_export_paths(report_path)
    with run_deliverable_lock(run_id):
        # WHY: any prior artifact or audit receipt identifies a generation, even if a file
        # is missing now. An explicit POST, not a download, can replace that generation.
        if not any(os.path.lexists(path) for path in (*export_paths.values(), audit_path_for(report_path))):
            request = CaseReportCreateRequest()
            draft = build_run_case_report(store, run_id, request, workspace.intake)
            actor = recorded_actor()
            _publish_report(store, run_id, request, draft, report_path, actor)
        return verified_case_report_response(export_paths, normalized, media_types[normalized])


def start_artifact_export(store: RunJobStore, run_id: str, owner: object | None, tz: str | None = None) -> dict[str, object]:
    """Queue the artifact export, keeping the workbook it replaces as a version."""
    try:
        options = {"tz": parse_tz(tz)[1]} if tz else {}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    generated_by = recorded_actor()
    with run_deliverable_lock(run_id):
        scope = run_scope(store, run_id)
        latest = ANALYSIS_RUNNER.latest(scope.output_dir, [ARTIFACT_EXPORT_KIND])
        if latest is not None and latest.get("status") in ACTIVE_STATUSES:
            raise HTTPException(status_code=409, detail="이미 아티팩트 내보내기를 만드는 중입니다")
        output_path = default_artifact_export_path(store, run_id)
        manifest_path = output_path.with_name(ARTIFACT_EXPORT_MANIFEST_NAME)
        previous = keep_previous_version(
            [output_path, manifest_path, audit_path_for(output_path)],
            output_path.with_name(ARTIFACT_EXPORT_HISTORY_DIR),
        )
        state = ANALYSIS_RUNNER.submit(scope, ARTIFACT_EXPORT_KIND, options, owner=owner, requested_by=generated_by)
    return {**public_state(state), "previous_version": str(previous) if previous else None}


def save_run_bookmark(store: RunJobStore, run_id: str, request: BookmarkCreateRequest) -> dict[str, object]:
    """Create or change one bookmark in the run's case JSON and record it in the audit."""
    source_name = normalize_bookmark_source(request.source)
    source_path = get_output_path(store, run_id, source_name)
    case_path = default_case_path(store, run_id)
    actor = recorded_actor()

    # WHY: verdict: the digest is taken while the case JSON is locked, so a file that takes long to read would hold up other verdicts.
    def review_hash(recorded: str) -> str | None:
        job = get_job(store, run_id)
        summary = job.summary or {}
        path = evidence_locator(summary)(recorded)
        if names_remote_or_device(path):
            return None
        try:
            file = Path(path).resolve()
            if any(file.is_relative_to(root) for root in allowed_source_roots(summary, job=job)) and file.is_file() and file.stat().st_size <= REVIEW_HASH_MAX_BYTES:
                with file.open("rb") as stream:
                    return hash_stream(stream, ("sha256",))["sha256"]
        except (OSError, ValueError, RuntimeError):
            # WHY: verdict: it is stored also when the source file cannot be read; the report then says that nothing was compared.
            return None
        return None

    try:
        with case_json_lock(case_path):
            try:
                payload = create_or_update_case_payload(
                    case_path,
                    case_id=request.case_id or f"run-{run_id}",
                    title=request.title or f"처리 작업 {run_id}",
                    source_path=source_path,
                    source_pointer=request.pointer,
                    bookmark_id=request.bookmark_id,
                    tags=normalize_bookmark_tags(request),
                    remove_tags=[str(item).strip() for item in (request.remove_tags or []) if str(item).strip()] or None,
                    note=request.note,
                    review_status=request.review_status,
                    include_in_report=request.include_in_report,
                    actor=actor,
                    review_hash=review_hash,
                )
            except (FileNotFoundError, CaseBookmarkError) as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            save_case_payload(case_path, payload)
            audit_output = audit_path_for(case_path)
            write_audit_record(
                audit_output,
                command="case",
                options={
                    "case_id": request.case_id,
                    "title": request.title,
                    "source": str(source_path),
                    "pointer": request.pointer,
                    "bookmark_id": request.bookmark_id,
                    "tags": normalize_bookmark_tags(request),
                    "review_status": request.review_status,
                    "include_in_report": request.include_in_report,
                    "actor": actor,
                },
                input_files=[("source-json", source_path)],
                output_files=[("case-json", case_path)],
            )
    except CaseJsonBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"case_path": str(case_path), "audit": str(audit_output), "case": payload}


def _write_submission_manifest(
    store: RunJobStore, run_id: str, workspace: CaseWorkspace, *, include_all: bool, max_items: int
) -> tuple[Path, dict[str, object], bytes]:
    """The run's submission manifest, its path and file bytes; the evidence is hashed at every call.

    The file and its audit record are written only when something but the time differs from the stored one, so
    repeated requests serve one file and its audit record stays that of the first."""
    manifest_path = default_submission_manifest_path(store, run_id)
    job = get_finished_job(store, run_id)
    linked = linked_case(workspace.intake, run_id, job.summary, served_run_output_dir(job))
    # WHY: a report being generated is moved and rewritten under this lock; the manifest must not describe half of that evidence.
    with run_deliverable_lock(run_id):
        manifest = build_run_submission_manifest(store, run_id, include_all=include_all, max_items=max_items, case=linked)
        stored = _stored_submission_manifest(manifest_path, manifest)
        if stored is not None:
            return manifest_path, *stored
        _keep_report(default_case_report_path(store, run_id), manifest_path, manifest_only=True)
        write_json_file(manifest_path, manifest)
        write_submission_audit(store, run_id, manifest_path, include_all=include_all, max_items=max_items)
        return manifest_path, manifest, manifest_path.read_bytes()


def _stored_submission_manifest(manifest_path: Path, manifest: dict[str, object]) -> tuple[dict[str, object], bytes] | None:
    """The stored manifest and its bytes when only its time differs from ``manifest`` and its audit record names it."""
    try:
        content = manifest_path.read_bytes()
        stored = json.loads(content)
        outputs = json.loads(audit_path_for(manifest_path).read_bytes())["integrity"]["generated_outputs"]
        if [item["sha256"] for item in outputs] != [hashlib.sha256(content).hexdigest()]:
            return None
        same = json.loads(json.dumps({**manifest, "generated_at": stored["generated_at"]})) == stored
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return (stored, content) if same else None


def _register_submission_routes(router: APIRouter, store: RunJobStore) -> None:
    """The run's case JSON, submission manifest and validation package."""

    @router.get("/api/runs/{run_id}/case")
    def get_run_case(run_id: str) -> dict[str, object]:
        case_path = default_case_path(store, run_id)
        if not case_path.is_file():
            return {"exists": False, "case_path": str(case_path), "case": None}
        try:
            case = bookmarks_here(load_case_payload(case_path), evidence_locator(get_job(store, run_id).summary or {}))
            return {"exists": True, "case_path": str(case_path), "case": split_earlier(case)}
        except CaseBookmarkError as exc:
            raise HTTPException(status_code=409, detail=str(exc))


    @router.get("/api/runs/{run_id}/submission-manifest")
    def get_submission_manifest(
        run_id: str,
        http_request: Request,
        include_all: bool = False,
        max_items: int = Query(REPORT_MAX_ITEMS, ge=1, le=REPORT_MAX_ITEMS),
    ) -> dict[str, object]:
        return _write_submission_manifest(store, run_id, http_request.app.state.case_workspace, include_all=include_all, max_items=max_items)[1]


    @router.get("/api/runs/{run_id}/submission-manifest/file")
    def download_submission_manifest(
        run_id: str,
        http_request: Request,
        include_all: bool = False,
        max_items: int = Query(REPORT_MAX_ITEMS, ge=1, le=REPORT_MAX_ITEMS),
    ) -> Response:
        manifest_path, _, content = _write_submission_manifest(store, run_id, http_request.app.state.case_workspace, include_all=include_all, max_items=max_items)
        return Response(
            content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{manifest_path.name}"'},
        )


    @router.get("/api/runs/{run_id}/validation-package")
    def get_run_validation_package(run_id: str) -> dict[str, object]:
        return _write_run_validation_package(store, run_id)[1]


    @router.get("/api/runs/{run_id}/validation-package/file")
    def download_run_validation_package(run_id: str) -> Response:
        """The package the last ``GET …/validation-package`` wrote; built here only when none exists.

        WHY: the package fresh-hashes the evidence source (a whole E01 image) and the console
        fetches the package before its file, so serving the written file keeps one hash pass per click.
        """
        package_path = default_run_validation_package_path(store, run_id)
        with run_deliverable_lock(run_id):
            content = package_path.read_bytes() if package_path.is_file() else None
        if content is None:
            package_path, _ = _write_run_validation_package(store, run_id)
            with run_deliverable_lock(run_id):
                content = package_path.read_bytes()
        return Response(
            content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{package_path.name}"'},
        )


def _register_case_report_routes(router: APIRouter, store: RunJobStore) -> None:
    """The case report and the reviewer bundle."""

    @router.get("/api/case-report/templates")
    def list_case_report_templates() -> dict[str, object]:
        """The ``template`` values of ``POST …/case-report``, with what each holds and its limits (Korean)."""
        return {"templates": report_templates()}


    @router.post("/api/runs/{run_id}/case-report")
    def create_case_report(run_id: str, request: CaseReportCreateRequest, http_request: Request) -> dict[str, object]:
        return generate_case_report(store, run_id, request, http_request.app.state.case_workspace)


    @router.get("/api/runs/{run_id}/case-report/file")
    def download_case_report(run_id: str, http_request: Request) -> FileResponse:
        return case_report_file(store, run_id, "md", http_request.app.state.case_workspace)


    @router.get("/api/runs/{run_id}/case-report/file/{format_name}")
    def download_case_report_format(run_id: str, format_name: str, http_request: Request) -> FileResponse:
        return case_report_file(store, run_id, format_name, http_request.app.state.case_workspace)


    @router.post("/api/runs/{run_id}/reviewer-bundle")
    def create_reviewer_bundle(run_id: str, request: ReviewerBundleCreateRequest, http_request: Request) -> dict[str, object]:
        get_job(store, run_id)
        with run_deliverable_lock(run_id):
            return _build_reviewer_bundle(
                store,
                run_id,
                http_request.app.state.case_workspace,
                include_all=request.include_all,
                max_items=request.max_items,
                title=request.title,
            )


    @router.get("/api/runs/{run_id}/reviewer-bundle/file")
    def download_reviewer_bundle(
        run_id: str, http_request: Request, max_items: int = Query(REPORT_MAX_ITEMS, ge=1, le=REPORT_MAX_ITEMS)
    ) -> Response:
        """The bundle the last ``POST …/reviewer-bundle`` built; built here only when none exists
        (a download is not a new version in the history folder). The archive is read under the
        run's lock, so a bundle generated meanwhile never moves it away mid-download. The SHA-256
        of the bytes sent is in ``X-RapidTriage-SHA256``, for the recipient to compare after transfer."""
        archive = default_reviewer_bundle_dir_path(store, run_id).with_suffix(".zip")
        with run_deliverable_lock(run_id):
            if not archive.is_file():
                payload = _build_reviewer_bundle(
                    store, run_id, http_request.app.state.case_workspace, include_all=False, max_items=max_items, title=None
                )
                archive = Path(str(payload.get("archive") or payload.get("outputs", {}).get("archive", "")))
            content = archive.read_bytes()
        return Response(
            content,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{archive.name}"',
                "X-RapidTriage-SHA256": hashlib.sha256(content).hexdigest(),
            },
        )


def _register_artifact_export_routes(router: APIRouter, store: RunJobStore, owner: object | None) -> None:
    """The background artifact export."""

    @router.post("/api/runs/{run_id}/artifact-export", status_code=202)
    def create_artifact_export(run_id: str, tz: str | None = Body(None, embed=True)) -> dict[str, object]:
        """전체 아티팩트 내보내기를 백그라운드 작업으로 시작합니다(워크북 1부 + 해시 매니페스트 CSV, core/artifact_export.py).

        # WHY: a ~1M-row workbook took minutes to stream and blocked the request (N18 evidence:
        # the manual QA run that reported it); this now runs like the existing search-index job
        # (analysis_kinds.ARTIFACT_EXPORT_KIND) and returns at once with a pollable status.
        """
        return start_artifact_export(store, run_id, owner, tz)


    @router.get("/api/runs/{run_id}/artifact-export/status")
    def get_artifact_export_status(run_id: str) -> dict[str, object]:
        """Progress/done of the background job the POST started (``status: "none"`` before any run)."""
        scope = run_scope(store, run_id, require_ready=False)
        latest = ANALYSIS_RUNNER.latest(scope.output_dir, [ARTIFACT_EXPORT_KIND])
        if latest is None:
            return {"run_id": run_id, "status": "none"}
        return {"run_id": run_id, **public_state(latest)}


    @router.get("/api/runs/{run_id}/artifact-export/file")
    def download_artifact_export(run_id: str) -> FileResponse:
        output_path = default_artifact_export_path(store, run_id)
        if not output_path.is_file():
            raise HTTPException(status_code=409, detail=EXPORT_NOT_READY_MESSAGE)
        if not artifact_export_is_whole(output_path, output_path.with_name(ARTIFACT_EXPORT_MANIFEST_NAME)):
            raise HTTPException(status_code=409, detail=EXPORT_CONFLICT_MESSAGE)
        return FileResponse(
            output_path,
            filename=output_path.name,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )


    @router.get("/api/runs/{run_id}/artifact-export/manifest")
    def download_artifact_export_manifest(run_id: str) -> FileResponse:
        output_path = default_artifact_export_path(store, run_id)
        manifest_path = output_path.with_name(ARTIFACT_EXPORT_MANIFEST_NAME)
        if not manifest_path.is_file():
            raise HTTPException(status_code=409, detail=EXPORT_NOT_READY_MESSAGE)
        # WHY: the running export job writes this evidence hash list row by row.
        latest = ANALYSIS_RUNNER.latest(run_scope(store, run_id, require_ready=False).output_dir, [ARTIFACT_EXPORT_KIND])
        if latest is not None and latest.get("status") in ACTIVE_STATUSES:
            raise HTTPException(status_code=409, detail=EXPORT_NOT_READY_MESSAGE)
        return FileResponse(manifest_path, filename=manifest_path.name, media_type="text/csv")


def _register_bookmark_routes(router: APIRouter, store: RunJobStore) -> None:
    """Bookmarks."""

    @router.post("/api/runs/{run_id}/bookmarks")
    def create_run_bookmark(run_id: str, request: BookmarkCreateRequest) -> dict[str, object]:
        return save_run_bookmark(store, run_id, request)


def build_reports_router(
    store: RunJobStore,
    *,
    owner: object | None = None,
) -> APIRouter:
    router = APIRouter()
    _register_submission_routes(router, store)
    _register_case_report_routes(router, store)
    _register_artifact_export_routes(router, store, owner)
    _register_bookmark_routes(router, store)
    return router
