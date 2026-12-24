"""Case and case note routes."""

from __future__ import annotations

import sqlite3
import uuid
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from ....core import telemetry
from ....core.case_db.base import CaseDatabaseError
from ....core.jobs import ACTIVE_JOB_STATUSES, RunJobStore
from ..case_access import request_case_access
from ..case_workspace import CaseWorkspace, checked_output_path
from ..models import CaseCreateRequest, CaseNoteCreateRequest, CasePatchRequest
from .lookup import (
    _actor,
    _case_error,
    _integrity_conflict,
    case_detail,
    case_or_404,
    evidence_with_runs,
)


def create_case_record(store: RunJobStore, workspace: CaseWorkspace, request: CaseCreateRequest) -> dict[str, Any]:
    """Create the case and record its telemetry."""
    case_number = request.case_number.strip()
    if not case_number:
        raise HTTPException(status_code=422, detail="사건 번호가 비어 있습니다")
    case_root = checked_output_path(request.case_root, label="케이스 폴더") if request.case_root.strip() else ""
    fields = request.model_dump()
    fields["case_number"] = case_number
    try:
        case = workspace.intake.create_case(
            case_id=f"case-{uuid.uuid4().hex[:12]}",
            fields=fields,
            case_root=case_root,
            actor=_actor("", request.examiner),
        )
    except CaseDatabaseError as exc:
        raise _case_error(exc) from exc
    except sqlite3.IntegrityError as exc:
        raise _integrity_conflict(exc) from exc
    detail = case_detail(store, workspace, case)
    telemetry.record(
        "case_created",
        {"evidence_slots": len(detail["evidence"]), "source": "wizard"},
        case_id=str(case["case_id"]),
    )
    return {"command": "case.create", "case": detail}


def remove_case_record(store: RunJobStore, workspace: CaseWorkspace, case_id: str, actor: str) -> dict[str, Any]:
    """Remove the case record and its run links; name what stays on disk."""
    case = case_or_404(workspace, case_id)
    evidence = evidence_with_runs(store, workspace, case_id)
    if any(run["status"] in ACTIVE_JOB_STATUSES for item in evidence for run in item["runs"]):
        raise HTTPException(status_code=409, detail="대기·진행 중인 처리 작업이 있는 케이스는 지울 수 없습니다. 취소한 뒤 끝나면 지우세요")
    if any(workspace.hash_running(str(item["citation_id"])) for item in evidence):
        raise HTTPException(status_code=409, detail="증거 해시를 계산하는 중입니다. 계산이 끝난 뒤 지우세요")
    try:
        removed = workspace.intake.remove_case(case_id, actor=_actor(actor, str(case["examiner"])))
    except CaseDatabaseError as exc:
        raise _case_error(exc) from exc
    return {
        "command": "case.remove",
        "case_id": case_id,
        "case_number": case["case_number"],
        "note_count": removed["note_count"],
        "kept": {
            "evidence": [item["path"] for item in evidence],
            "run_folders": [run["output_dir"] for item in evidence for run in item["runs"] if run["output_dir"]],
        },
    }


def register_case_routes(router: APIRouter, store: RunJobStore, workspace: CaseWorkspace) -> None:
    """Create, list, read and change cases."""

    @router.post("/api/cases", status_code=201)
    def create_case(request: CaseCreateRequest) -> dict[str, Any]:
        return create_case_record(store, workspace, request)

    @router.get("/api/cases")
    def list_cases(request: Request) -> dict[str, Any]:
        cases = workspace.intake.list_cases()
        access = request_case_access(request)
        if access is not None:
            cases = [case for case in cases if case["case_id"] in access.readable_cases]
        visible = access.listed_runs if access is not None else None
        return {"command": "case.list", "cases": [case_detail(store, workspace, case, visible) for case in cases], "count": len(cases)}

    @router.get("/api/cases/{case_id}")
    def get_case(case_id: str, request: Request) -> dict[str, Any]:
        access = request_case_access(request)
        return {"command": "case.get", "case": case_detail(store, workspace, case_or_404(workspace, case_id), access.listed_runs if access else None)}

    @router.patch("/api/cases/{case_id}")
    def patch_case(case_id: str, request: CasePatchRequest) -> dict[str, Any]:
        current = case_or_404(workspace, case_id)
        changes = request.model_dump(exclude_unset=True, exclude={"actor"})
        changes = {key: value for key, value in changes.items() if value is not None}
        if "case_number" in changes and not str(changes["case_number"]).strip():
            raise HTTPException(status_code=422, detail="사건 번호가 비어 있습니다")
        try:
            case = workspace.intake.update_case(case_id, changes, actor=_actor(request.actor, str(current["examiner"])))
        except CaseDatabaseError as exc:
            raise _case_error(exc) from exc
        return {"command": "case.update", "case": case_detail(store, workspace, case)}


    @router.delete("/api/cases/{case_id}")
    def remove_case(case_id: str, actor: str = Query("", max_length=200)) -> dict[str, Any]:
        """Removes the case from the list and unlinks its runs; evidence, run folders, verdicts and the audit trail stay.

        409 while a run of the case is queued/running or an evidence hash is being calculated."""
        return remove_case_record(store, workspace, case_id, actor)


def register_note_routes(router: APIRouter, workspace: CaseWorkspace) -> None:
    """Case notes."""

    @router.get("/api/cases/{case_id}/notes")
    def list_notes(case_id: str, include_deleted: bool = False) -> dict[str, Any]:
        try:
            payload = workspace.intake.list_notes(case_id, include_deleted=include_deleted)
        except CaseDatabaseError as exc:
            raise _case_error(exc) from exc
        return {"command": "case.note.list", "case_id": case_id, **payload}

    @router.post("/api/cases/{case_id}/notes", status_code=201)
    def add_note(case_id: str, request: CaseNoteCreateRequest) -> dict[str, Any]:
        case = case_or_404(workspace, case_id)
        text = request.text.strip()
        if not text:
            raise HTTPException(status_code=422, detail="메모 내용이 비어 있습니다")
        try:
            note = workspace.intake.add_note(case_id, text=text, author=_actor(request.author, str(case["examiner"])))
        except CaseDatabaseError as exc:
            raise _case_error(exc) from exc
        return {"command": "case.note.add", "note": note}

    @router.delete("/api/cases/{case_id}/notes/{note_id}")
    def delete_note(case_id: str, note_id: int, actor: str = Query("", max_length=200)) -> dict[str, Any]:
        case = case_or_404(workspace, case_id)
        try:
            note = workspace.intake.delete_note(case_id, note_id, actor=_actor(actor, str(case["examiner"])))
        except CaseDatabaseError as exc:
            raise _case_error(exc) from exc
        return {"command": "case.note.delete", "note": note}
