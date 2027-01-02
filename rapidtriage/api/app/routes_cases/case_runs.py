"""Case run, processing snapshot and problem routes."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from starlette.concurrency import run_in_threadpool

from ....core import telemetry
from ....core.audit import write_text_atomic
from ....core.case_db.base import CaseDatabaseError
from ....core.case_db.intake import same_local_path
from ....core.jobs import (
    ACTIVE_JOB_STATUSES,
    RunControlConflict,
    RunJob,
    RunJobStore,
    RunOutputDirBusy,
    RunRequest,
    default_output_parent,
)
from ....core.run.output_claim import holds_run_results
from ....core.run.profiles import RUN_PROFILES
from ..case_access import refuse_folder_of_another_case, request_case_access
from ..case_workspace import (
    SNAPSHOT_FILE_NAME,
    CaseWorkspace,
    build_processing_snapshot,
    checked_local_path,
    evidence_slug,
    infer_source_type,
    run_brief,
    same_output_path,
)
from ..helpers import (
    get_job,
    job_output_dir,
    server_actor,
    validate_run_evidence_source,
)
from ..models import CaseRunCreateRequest, CaseRunLinkRequest
from ..run_inputs import run_request_from_body
from ..run_problems import PROBLEM_MAX_LIMIT, PROBLEM_PREVIEW_LIMIT, build_run_problems
from ..run_wait import RunWaits
from .lookup import (
    _actor,
    _case_error,
    _integrity_conflict,
    case_or_404,
    visible_snapshots,
)


def _same_output_dir_job(store: RunJobStore, output_dir: str) -> str | None:
    """Run id of a queued/running job that already writes into ``output_dir`` (None when free)."""
    for other in store.list():
        if other.status not in ("queued", "running"):
            continue
        other_dir = job_output_dir(other)
        if other_dir is not None and same_output_path(str(other_dir), output_dir):
            return other.run_id
    return None


def _save_snapshot(folder: Path, snapshot: dict[str, object]) -> Path:
    target = folder / SNAPSHOT_FILE_NAME
    write_text_atomic(target, json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True))
    return target


def snapshot_writer(snapshot: dict[str, object]) -> Callable[[Path], None]:
    """Publish the case only after the worker takes over the output folder."""
    content = {key: value for key, value in snapshot.items() if key != "file"}

    def publish(folder: Path) -> None:
        _save_snapshot(folder, content)

    return publish


def _write_snapshot_file(output_dir: Path | None, snapshot: dict[str, object]) -> tuple[str | None, str | None]:
    if output_dir is None:
        return None, "출력 폴더를 알 수 없습니다"
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        return str(_save_snapshot(output_dir, snapshot)), None
    except OSError as exc:
        return None, f"스냅숏 파일을 쓰지 못했습니다: {exc}"


def queue_case_run(store: RunJobStore, workspace: CaseWorkspace, submit_lock: threading.Lock, case_id: str, request: CaseRunCreateRequest) -> tuple[str, dict[str, Any]]:
    """Queue the case run and record its processing snapshot: ``(run_id, snapshot fields)``."""
    case = case_or_404(workspace, case_id)
    try:
        evidence = workspace.intake.get_evidence(case_id, request.evidence_citation_id.strip())
    except CaseDatabaseError as exc:
        raise _case_error(exc) from exc
    if request.mode not in RUN_PROFILES:
        raise HTTPException(status_code=422, detail=f"알 수 없는 처리 모드입니다: {request.mode}")
    evidence_path = str(evidence["path"])
    if request.root.strip() and not same_local_path(request.root.strip(), evidence_path):
        raise HTTPException(status_code=422, detail="처리 작업 경로가 증거 경로와 다릅니다")
    root = checked_local_path(evidence_path, label="증거", confine_to_analysis_roots=True)
    if not Path(root).exists():
        raise HTTPException(status_code=422, detail=f"증거 경로가 없습니다: {root}")
    explicit_output = bool(request.output_dir and request.output_dir.strip())
    if explicit_output:
        output_dir = checked_local_path(str(request.output_dir), label="출력 폴더")
    else:
        output_dir = _default_run_output_dir(case, evidence, case_id, root, request.mode)
    run_request = run_request_from_body(request, root=root, output_dir=output_dir)
    processed_root = run_request.approved_root or root
    if not same_local_path(processed_root, evidence_path):
        raise HTTPException(status_code=422, detail="처리 작업 경로가 증거 경로와 다릅니다")
    try:
        validate_run_evidence_source(processed_root, run_request.approved_inputs)
    except HTTPException as exc:
        raise HTTPException(status_code=422, detail=f"이 증거는 바로 처리할 수 없습니다: {exc.detail}") from exc
    snapshot = build_processing_snapshot(run_request=run_request, case=case, evidence=evidence, origin="case-run")

    with submit_lock:
        reuse = False
        if explicit_output and output_dir:
            # Two concurrent runs in one folder overwrite each other's summary, case DB and snapshot.
            busy = _same_output_dir_job(store, output_dir)
            if busy:
                raise HTTPException(
                    status_code=409,
                    detail=f"같은 출력 폴더를 쓰는 처리 작업({busy})이 대기·실행 중입니다. 출력 폴더를 비우거나 다른 폴더를 지정하세요",
                )
            refuse_folder_of_another_case(store, workspace, output_dir, processed_root, case_id)
            folder = Path(output_dir)
            reuse = holds_run_results(folder) or (folder / SNAPSHOT_FILE_NAME).exists()
        try:
            job = store.submit(run_request, owner=server_actor(), prepare_output=snapshot_writer(snapshot) if reuse else None)
        except RunOutputDirBusy as exc:
            raise HTTPException(status_code=409, detail=str(exc))
    telemetry.link_run_case(job.run_id, case_id)
    # A reused folder still identifies the previous case until the worker claims it.
    snapshot_dir = workspace.linked_snapshot_dir(job.run_id) if reuse else job_output_dir(job)
    file_path, file_error = _write_snapshot_file(snapshot_dir, snapshot)
    try:
        saved = workspace.intake.save_snapshot(
            run_id=job.run_id, case_id=case_id, evidence_citation_id=str(evidence["citation_id"]),
            snapshot={**snapshot, "file": file_path}, actor=_actor(request.actor, str(case["examiner"])),
            audit_params={"snapshot_file": file_path, "snapshot_file_error": file_error},
        )
    except (CaseDatabaseError, sqlite3.Error) as exc:
        raise _stop_unlinked_run(store, job.run_id, exc) from exc
    return job.run_id, {"snapshot": saved, "snapshot_file": file_path, "snapshot_file_error": file_error}


def _stop_unlinked_run(store: RunJobStore, run_id: str, cause: Exception) -> HTTPException:
    """Cancel a queued run the case could not record, so that it does not go on outside the case; what to answer."""
    try:
        store.cancel(run_id, by=server_actor())
        outcome = "그 처리 작업을 취소했습니다. 원인을 해결한 뒤 다시 시작하세요"
    except (KeyError, OSError, RunControlConflict) as exc:
        outcome = f"취소도 하지 못했습니다({exc}). 끝난 뒤 케이스의 '처리 작업 연결'로 연결하세요"
    return HTTPException(status_code=409, detail=f"처리 작업 {run_id}을(를) 사건에 기록하지 못했습니다({cause}). {outcome}")


def _request_with_output_dir(job: RunJob) -> RunRequest:
    """The run's request naming the folder the run writes, also when it asked for the default folder."""
    output = job_output_dir(job)
    return job.request if job.request.output_dir or output is None else replace(job.request, output_dir=str(output))


def case_link_of(store: RunJobStore, workspace: CaseWorkspace, run_id: str) -> dict[str, object] | None:
    """The case link of ``run_id``, else of the runs it retries (``None`` without one); 409 while the case DB cannot tell.

    WHY: a retry whose link could not be saved is cancelled; the evidence of the next retry still belongs to the case."""
    lineage: list[str] = []
    try:
        while run_id and run_id not in lineage:
            linked = workspace.intake.get_snapshot(run_id)
            if linked is not None:
                return linked
            lineage.append(run_id)
            run_id = store.get(run_id).retry_of_run_id or ""
        return None
    except KeyError:
        return None
    except (CaseDatabaseError, sqlite3.Error, OSError) as exc:
        raise HTTPException(status_code=409, detail=f"처리 작업이 사건에 연결되어 있는지 확인할 수 없습니다: {exc}") from exc


def link_retry_to_case(store: RunJobStore, workspace: CaseWorkspace, linked: dict[str, object], job: RunJob) -> None:
    """Record a retry under the case and evidence of the run it retries, as a case run started now.

    A forced link (run path differs from the evidence path) stays forced, with its reason. A resume
    reuses the retried run's output folder, so its snapshot file goes to the workspace instead of
    replacing the one the retried run's case record names.
    """
    case_id = str(linked["case_id"])
    previous = linked.get("snapshot")
    forced = previous.get("forced_link") if isinstance(previous, dict) else None
    try:
        case = workspace.intake.get_case(case_id)
        evidence = workspace.intake.get_evidence(case_id, str(linked["evidence_citation_id"]))
        snapshot = build_processing_snapshot(
            run_request=_request_with_output_dir(job), case=case, evidence=evidence, origin="case-run"
        )
        audit_params: dict[str, object] = {"retry_of_run_id": job.retry_of_run_id}
        if isinstance(forced, dict):
            snapshot["forced_link"] = dict(forced)
            audit_params.update(forced=True, force_reason=forced.get("reason"), run_root=forced.get("run_root"),
                                evidence_path=forced.get("evidence_path"))
        snapshot_dir = workspace.linked_snapshot_dir(job.run_id) if job.request.resume else job_output_dir(job)
        file_path, file_error = _write_snapshot_file(snapshot_dir, snapshot)
        snapshot["file"] = file_path
        audit_params.update(snapshot_file=file_path, snapshot_file_error=file_error)
        workspace.intake.save_snapshot(
            run_id=job.run_id, case_id=case_id, evidence_citation_id=str(evidence["citation_id"]),
            snapshot=snapshot, actor=_actor("", str(case["examiner"])), audit_params=audit_params,
        )
    except (CaseDatabaseError, sqlite3.Error) as exc:
        raise _stop_unlinked_run(store, job.run_id, exc) from exc
    telemetry.link_run_case(job.run_id, case_id)


def link_finished_run(
    store: RunJobStore, workspace: CaseWorkspace, case_id: str, request: CaseRunLinkRequest
) -> dict[str, Any]:
    """Link an already finished run to the case and one of its evidence items."""
    case = case_or_404(workspace, case_id)
    job = get_job(store, request.run_id)
    if job.status in ("queued", "running"):
        raise HTTPException(status_code=409, detail="실행 중인 처리 작업은 끝난 뒤 케이스에 연결할 수 있습니다")
    existing = workspace.intake.get_snapshot(job.run_id)
    if existing is not None:
        linked = case_or_404(workspace, str(existing["case_id"])) if existing["case_id"] != case_id else case
        raise HTTPException(status_code=409, detail=f"이미 케이스 {linked['case_number']}에 연결된 처리 작업입니다")
    actor = _actor(request.actor, str(case["examiner"]))
    force_reason = request.force_reason.strip()
    if request.force and not force_reason:
        raise HTTPException(status_code=422, detail="강제 연결 사유를 입력하세요")
    run_root = job.request.approved_root or job.request.root
    try:
        evidence, forced = _linked_evidence(workspace, case_id, request, run_root, actor)
        snapshot = build_processing_snapshot(
            run_request=_request_with_output_dir(job), case=case, evidence=evidence, origin="linked-run", summary=job.summary
        )
        if forced:
            snapshot["forced_link"] = {"reason": force_reason, "run_root": run_root,
                                       "evidence_path": evidence["path"]}
        # A finished run's output folder is not touched after the fact: the linked snapshot file
        # lives in the workspace (next to the cases DB) and its path is in the audit.
        file_path, file_error = _write_snapshot_file(workspace.linked_snapshot_dir(job.run_id), snapshot)
        snapshot["file"] = file_path
        audit_params: dict[str, object] = {"snapshot_file": file_path, "snapshot_file_error": file_error}
        if forced:
            audit_params.update(forced=True, force_reason=force_reason, run_root=run_root,
                                evidence_path=evidence["path"])
        saved = workspace.intake.save_snapshot(
            run_id=job.run_id, case_id=case_id, evidence_citation_id=str(evidence["citation_id"]),
            snapshot=snapshot, actor=actor, action="run.linked", audit_params=audit_params,
        )
    except CaseDatabaseError as exc:
        raise _case_error(exc) from exc
    except sqlite3.IntegrityError as exc:
        raise _integrity_conflict(exc) from exc
    except OSError as exc:
        raise HTTPException(status_code=422, detail=f"증거 경로를 읽을 수 없습니다: {exc}") from exc
    telemetry.link_run_case(job.run_id, case_id)
    return {"command": "case.run.link", "case_id": case_id, "snapshot": saved,
            "snapshot_file": file_path, "snapshot_file_error": file_error}


def processing_snapshot(store: RunJobStore, workspace: CaseWorkspace, run_id: str) -> dict[str, Any]:
    """The run's stored processing snapshot, else one built from its request."""
    try:
        saved = workspace.intake.get_snapshot(run_id)
    except (CaseDatabaseError, sqlite3.Error, OSError):
        # The workspace case DB is unusable: the run still shows its request snapshot.
        saved = None
    if saved is not None:
        case = None
        evidence = None
        try:
            case = workspace.intake.get_case(str(saved["case_id"]))
            evidence = workspace.present_evidence(
                workspace.intake.get_evidence(str(saved["case_id"]), str(saved["evidence_citation_id"]))
            )
        except CaseDatabaseError:
            pass
        return {"command": "run.processing-snapshot", "source": "case-db", **saved, "case": case,
                "evidence": evidence}
    job = get_job(store, run_id)
    snapshot = build_processing_snapshot(
        run_request=job.request, case=None, evidence=None, origin="run-request", summary=job.summary
    )
    return {"command": "run.processing-snapshot", "source": "run-request", "run_id": run_id, "case_id": None,
            "evidence_citation_id": None, "captured_at": job.created_at, "snapshot": snapshot, "case": None,
            "evidence": None}


def _linked_evidence(
    workspace: CaseWorkspace, case_id: str, request: CaseRunLinkRequest, run_root: str, actor: str
) -> tuple[dict[str, object], bool]:
    """The evidence item a finished run belongs to, and whether its path mismatch was forced.

    Without a citation the item is found by the run's path, else created with ``evidence_number``.
    """
    if (request.evidence_citation_id or "").strip():
        evidence = workspace.intake.get_evidence(case_id, str(request.evidence_citation_id).strip())
        # The citation's 증거 번호 must name the evidence the run actually processed.
        if run_root and same_local_path(run_root, str(evidence["path"])):
            return evidence, False
        if not request.force:
            raise HTTPException(status_code=422, detail="처리 작업 경로가 증거 경로와 다릅니다")
        return evidence, True
    root = (
        checked_local_path(run_root, label="처리 작업 증거", confine_to_analysis_roots=True)
        if run_root
        else ""
    )
    if root != run_root and not same_local_path(root, run_root):
        raise HTTPException(status_code=422, detail="처리 작업 경로가 증거 경로와 다릅니다")
    evidence = workspace.intake.find_evidence_by_path(case_id, root) if root else None
    if evidence is not None:
        return evidence, False
    number = (request.evidence_number or "").strip()
    if not number:
        raise HTTPException(status_code=422, detail="증거 번호 값이 필요합니다")
    if not root:
        raise HTTPException(status_code=422, detail="처리 작업에 증거 경로가 없어 증거를 만들 수 없습니다")
    path = Path(root)
    evidence = workspace.intake.add_evidence(
        case_id,
        evidence_number=number,
        display_name=path.name or root,
        source_type=infer_source_type(path),
        path=root,
        size_bytes=path.stat().st_size if path.is_file() else None,
        hash_verify=False,
        hash_expected="",
        hash_status="not-requested",
        hash_message="",
        actor=actor,
    )
    return evidence, False


def _default_run_output_dir(case: dict[str, object], evidence: dict[str, object], case_id: str, root: str, mode: str) -> str:
    # WHY: no output folder given: the run goes under the case folder, else under one folder per case
    # away from the evidence, so a case's runs stay together and nothing is written to the evidence disk.
    case_folder = (
        Path(str(case["case_root"]))
        if case.get("case_root")
        else default_output_parent(Path(root)) / f"rapidtriage-case-{evidence_slug(str(case.get('case_number') or case_id))}"
    )
    stamp = uuid.uuid4().hex[:8]
    return str(case_folder / f"{evidence_slug(str(evidence['evidence_number']))}-rapidtriage-run-{mode}-{stamp}")


def register_case_run_routes(router: APIRouter, store: RunJobStore, workspace: CaseWorkspace, run_waits: RunWaits) -> None:
    """Runs of a case, their processing snapshots and problems."""
    # The output-folder check and the submit are one step (two case runs cannot both pass the check).
    submit_lock = threading.Lock()

    @router.post("/api/cases/{case_id}/runs", status_code=202)
    async def create_case_run(case_id: str, request: CaseRunCreateRequest) -> dict[str, Any]:
        run_id, snapshot_fields = await run_in_threadpool(queue_case_run, store, workspace, submit_lock, case_id, request)
        if request.wait:
            await run_waits.wait(store, run_id)
        # Read after the wait: a run that ended right after the cap is reported as ended (PR #89 review P3).
        run = await run_in_threadpool(lambda: store.get(run_id).to_dict(include_summary=request.wait))
        if request.wait:
            run["wait_timed_out"] = run["status"] in ACTIVE_JOB_STATUSES
        return {"command": "case.run.create", "case_id": case_id, "run": run, **snapshot_fields}

    @router.post("/api/cases/{case_id}/runs/link", status_code=201)
    def link_case_run(case_id: str, request: CaseRunLinkRequest) -> dict[str, Any]:
        return link_finished_run(store, workspace, case_id, request)

    @router.get("/api/cases/{case_id}/runs")
    def list_case_runs(case_id: str, request: Request) -> dict[str, Any]:
        case_or_404(workspace, case_id)
        access = request_case_access(request)
        evidence = {str(item["citation_id"]): item for item in workspace.intake.list_evidence(case_id)}
        runs = []
        for snap in visible_snapshots(workspace, case_id, access.listed_runs if access else None):
            item = evidence.get(str(snap["evidence_citation_id"]), {})
            runs.append({
                **run_brief(store, str(snap["run_id"])),
                "evidence_citation_id": snap["evidence_citation_id"],
                "evidence_number": item.get("evidence_number", ""),
                "captured_at": snap["captured_at"],
            })
        return {"command": "case.run.list", "case_id": case_id, "runs": runs, "count": len(runs)}

    @router.get("/api/runs/{run_id}/processing-snapshot")
    def get_processing_snapshot(run_id: str) -> dict[str, Any]:
        return processing_snapshot(store, workspace, run_id)

    @router.get("/api/runs/{run_id}/problems")
    def get_run_problems(
        run_id: str,
        reason_id: str | None = Query(None, max_length=64),
        limit: int = Query(PROBLEM_PREVIEW_LIMIT, ge=1, le=PROBLEM_MAX_LIMIT),
    ) -> dict[str, Any]:
        return build_run_problems(store, run_id, reason_id=reason_id, limit=limit)
