"""Routes that create, import, list, cancel, retry and remove runs."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from ....core.e01_lazy import ensure_lazy_trees_below
from ....core.jobs import (
    ACTIVE_JOB_STATUSES,
    RunControlConflict,
    RunJob,
    RunJobStore,
    RunOutputDirBusy,
)
from ....core.jobs.statuses import SUPERSEDED_MESSAGE
from ....core.run.plan import plan_counts_brief
from ..analysis_kinds import cross_case_eligibility
from ..case_access import refuse_folder_of_another_case, request_case_access
from ..case_workspace import CaseWorkspace, checked_run_summary_path
from ..helpers import (
    direct_read_stats_payload,
    get_job,
    get_job_payload,
    remember_source,
    run_progress_payload,
    server_actor,
    validate_run_evidence_source,
)
from ..models import (
    RunCreateRequest,
    RunImportRequest,
    RunOutputCheckRequest,
    RunRetryRequest,
)
from ..routes_cases.case_runs import case_link_of, link_retry_to_case, snapshot_writer
from ..run_inputs import check_retry_paths, run_output_check, run_request_from_body
from ..run_problems import problem_level_counts
from ..run_wait import RunWaits
from ..search_index_service import search_index_available

# Runs whose list row carries ``progress`` (interrupted: the last plan state).
PROGRESS_RUN_STATUSES = frozenset({"queued", "running", "interrupted"})
CURRENT_TASKS_MAX = 3


def compact_run_progress(progress: Mapping[str, object] | None) -> dict[str, object] | None:
    """Stage, provider counts, and running provider kinds from run progress.

    Run plan (P2 §3.4): ``plan_counts`` (group/task totals and task counts by
    status), ``heartbeat_at``, ``live``/``stale`` and ``current`` (up to three
    running tasks with ``rows_so_far``).
    """
    if not isinstance(progress, Mapping):
        return None
    running = progress.get("running") if isinstance(progress.get("running"), list) else []
    plan = progress.get("plan") if isinstance(progress.get("plan"), Mapping) else None
    current: list[dict[str, object]] = []
    if plan is not None:
        for group in plan.get("groups") or []:
            for task in (group.get("tasks") or []) if isinstance(group, Mapping) else []:
                if isinstance(task, Mapping) and task.get("status") == "running" and len(current) < CURRENT_TASKS_MAX:
                    current.append(
                        {
                            "task": task.get("id"),
                            "label": task.get("label"),
                            "group": group.get("id"),
                            "group_label": group.get("label"),
                            "rows_so_far": int(task.get("rows_so_far") or 0),
                            "started_at": task.get("started_at"),
                        }
                    )
    return {
        "status": progress.get("status"),
        "stage": progress.get("stage"),
        "completed_count": progress.get("completed_count"),
        "total_count": progress.get("total_count"),
        "error_count": progress.get("error_count"),
        "running": [
            str(item.get("kind")) if isinstance(item, Mapping) else str(item)
            for item in running
        ],
        "updated_at": progress.get("updated_at"),
        "heartbeat_at": progress.get("heartbeat_at"),
        "live": bool(progress.get("live")),
        "stale": bool(progress.get("stale")),
        "plan_counts": plan_counts_brief(plan),
        "plan_outcome": plan.get("outcome") if plan is not None else None,
        "current": current,
    }


def _folder_fields(job: RunJob) -> dict[str, object]:
    """List and detail must not advertise another run's files."""
    if job.superseded_by:
        return {
            "case_db_available": False,
            "cross_case_eligible": False,
            "cross_case_ineligible_reason": SUPERSEDED_MESSAGE.format(job.superseded_by),
            "search_index_available": False,
        }
    fields = cross_case_eligibility(job)
    fields["search_index_available"] = search_index_available(job)
    if job.summary is not None or job.started_at:
        direct_read = direct_read_stats_payload(job)
        if direct_read is not None and (job.summary is not None or run_progress_payload(job) is not None):
            fields["direct_read"] = direct_read
    return fields


def register_lifecycle_routes(router: APIRouter, store: RunJobStore, run_waits: RunWaits, workspace: CaseWorkspace) -> None:
    """Create, import, list, read, remove, cancel and retry runs."""
    counted: dict[str, tuple[object, str | None, dict[str, int]]] = {}

    def problem_counts(job: RunJob) -> dict[str, int]:
        summary, outcome, counts = counted.get(job.run_id, (None, None, {}))
        # WHY: provenance: a later run in the folder adds problems to those of the summary.
        if summary is not job.summary or outcome != job.plan_outcome:
            counts = problem_level_counts(job.summary or {})
            counted[job.run_id] = (job.summary, job.plan_outcome, counts)
        return counts

    @router.post("/api/runs", status_code=202)
    async def create_run(request: RunCreateRequest) -> dict[str, Any]:
        def queue_run() -> str:
            run_request = run_request_from_body(request)
            root = run_request.approved_root or run_request.root
            validate_run_evidence_source(root, run_request.approved_inputs)
            refuse_folder_of_another_case(store, workspace, run_request.output_dir, root, None)
            try:
                return store.submit(run_request, owner=server_actor()).run_id
            except RunOutputDirBusy as exc:
                raise HTTPException(status_code=409, detail=str(exc))

        run_id = await run_in_threadpool(queue_run)
        if request.wait:
            await run_waits.wait(store, run_id)
        # Read after the wait: a run that ended right after the cap is reported as ended (PR #89 review P3).
        payload = await run_in_threadpool(lambda: store.get(run_id).to_dict(include_summary=request.wait))
        if request.wait:
            payload["wait_timed_out"] = payload["status"] in ACTIVE_JOB_STATUSES
        return payload


    @router.post("/api/run-output-check")
    def check_run_output_folder(request: RunOutputCheckRequest) -> dict[str, Any]:
        """Whether the folder a run would use can be written and has room; leaves no file behind."""
        return run_output_check(request).to_dict()


    @router.post("/api/runs/import", status_code=201)
    def import_run(request: RunImportRequest) -> dict[str, Any]:
        # Output roots only: an imported run's folder is written to (extract,
        # notes, reports, analyses), so it may never be an evidence folder. The
        # summary file inside it is checked too and read bounded (audit 1129 #4).
        summary_path = checked_run_summary_path(request.output_dir, label="가져올 처리 작업 출력 폴더")
        try:
            job = store.import_completed_run(summary_path, owner=server_actor())
        except (RunOutputDirBusy, RunControlConflict) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (FileNotFoundError, OSError, json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        # WHY: an imported run's on-demand E01 tree reads its evidence from the image only while a
        # provider serves it; server startup starts one per stored run, an import starts its own.
        remember_source(job)
        output_dir = job.output_dir()
        if output_dir is not None and output_dir.is_dir():
            ensure_lazy_trees_below(output_dir)
        return job.to_dict(include_summary=True)


    @router.get("/api/runs")
    def list_runs(request: Request) -> dict[str, Any]:
        runs = []
        access = request_case_access(request)
        for job in store.list():
            if access is not None and job.run_id not in access.listed_runs:
                continue
            row = job.to_dict()
            row.update(_folder_fields(job))
            if job.summary is not None:
                row["problem_counts"] = problem_counts(job)
            if job.status in PROGRESS_RUN_STATUSES:
                # Compact live progress for the run card (full payload on
                # GET /api/runs/{run_id}); finished runs skip the file read.
                row["progress"] = compact_run_progress(run_progress_payload(job))
            runs.append(row)
        return {"runs": runs}


    @router.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        payload = get_job_payload(store, run_id, include_summary=True)
        # Live per-provider progress (rapidtriage-run-progress.json); null
        # until the run has written it.
        job = get_job(store, run_id, allow_unconfined_import=True)
        payload["progress"] = run_progress_payload(job)
        payload.update(_folder_fields(job))
        return payload


    @router.delete("/api/runs/{run_id}", status_code=204)
    def delete_run(run_id: str) -> None:
        """Removes the run from the list (its folder stays); the store records who removed it.

        409 while the run is queued/running (its status and output folder claim stay)."""
        try:
            store.remove(run_id, actor=server_actor())
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RunControlConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))


    @router.post("/api/runs/{run_id}/cancel")
    def cancel_run(run_id: str) -> dict[str, Any]:
        """"모두 취소" (= ``plan/control`` ``cancel_all``); the response adds the current ``plan``."""
        try:
            payload = store.cancel(run_id, by=server_actor()).to_dict(include_summary=True)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RunControlConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        payload["plan"] = store.plan_view(run_id)
        return payload


    @router.post("/api/runs/{run_id}/retry", status_code=202)
    def retry_run(run_id: str, body: RunRetryRequest | None = None) -> dict[str, Any]:
        """Run a failed/cancelled/interrupted run again; ``{resume: true}`` = "이어서 실행" (completed tasks reused).

        A fresh retry writes a new output folder (``<folder>-retry-<id>`` next to an explicit one);
        409 (Korean) while another queued/running run writes into the target folder. The retry of a
        run linked to a case is linked to the same case and evidence item."""
        resume = bool(body.resume) if body is not None else False
        previous = get_job(store, run_id, allow_superseded=True)
        checked_request = check_retry_paths(
            previous,
            resume=resume,
            lookup=lambda previous_id: next((item for item in store.list() if item.run_id == previous_id), None),
        )
        linked = case_link_of(store, workspace, run_id)
        prepare_output = None
        if resume and previous.preparation_pending:
            snapshot = linked.get("snapshot") if linked else None
            if not isinstance(snapshot, dict) or not snapshot.get("case") or not snapshot.get("evidence"):
                raise HTTPException(status_code=409, detail="이어서 실행할 사건의 처리 기록을 확인할 수 없습니다")
            prepare_output = snapshot_writer(snapshot)
        try:
            job = store.retry(run_id, resume=resume, owner=server_actor(), checked_request=checked_request, prepare_output=prepare_output)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        if linked is not None:
            link_retry_to_case(store, workspace, linked, job)
        payload = job.to_dict(include_summary=True)
        payload["retry_mode"] = "resume" if resume else "fresh"
        return payload
