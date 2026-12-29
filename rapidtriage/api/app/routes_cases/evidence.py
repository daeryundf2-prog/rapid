"""Case evidence routes."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from ....core import telemetry
from ....core.case_db.base import CaseDatabaseError
from ....core.jobs import RunJobStore
from ....core.run.output_check import evidence_size_bytes
from ....core.telemetry.derive import evidence_input_kind
from ..case_access import request_case_access
from ..case_workspace import (
    CaseWorkspace,
    checked_local_path,
    expected_hash_algorithm,
    infer_source_type,
    raw_split_part_count,
    run_readiness,
    validate_evidence_kind,
)
from ..models import CaseEvidenceCheckRequest, CaseEvidenceCreateRequest
from .lookup import (
    _actor,
    _case_error,
    _integrity_conflict,
    case_or_404,
    evidence_with_runs,
)


def register_evidence(workspace: CaseWorkspace, case_id: str, request: CaseEvidenceCreateRequest) -> dict[str, Any]:
    """Check and store one evidence item, then start its hash when asked."""
    case = case_or_404(workspace, case_id)
    number = request.evidence_number.strip()
    if not number:
        raise HTTPException(status_code=422, detail="증거 번호가 비어 있습니다")
    lexical = checked_local_path(request.path, label="증거", confine_to_analysis_roots=True)
    path = Path(lexical)
    validate_evidence_kind(path, request.source_type)
    algorithm = expected_hash_algorithm(request.expected_hash) if request.verify_hash else None
    # WHY: an E01's expected hash is now compared against the decoded EWF media digest (#9
    # rework), not the container bytes, so an expected value is accepted here; the hash worker
    # stores "media-not-hashed" when the media stream cannot be decoded for this evidence.
    if request.expected_hash.strip() and request.source_type == "raw" and raw_split_part_count(path) > 1:
        raise HTTPException(
            status_code=422,
            detail="분할 RAW 이미지는 선택한 조각 파일의 바이트만 해시하므로 전체 매체 해시와 비교할 수 없습니다. 기대 해시 없이 계산만 하세요",
        )
    if request.expected_hash.strip() and not request.verify_hash:
        raise HTTPException(status_code=422, detail="기대 해시는 해시 검증을 켠 경우에만 지정할 수 있습니다")
    hashable = path.is_file()
    if not request.verify_hash:
        status, message = "not-requested", ""
    elif not hashable:
        status, message = "not-applicable", "폴더 증거는 해시를 계산하지 않습니다"
    else:
        status, message = "hashing", f"기대값 {algorithm.upper()}" if algorithm else ""
    try:
        size = evidence_size_bytes(path) if hashable else None
    except OSError:
        size = None
    try:
        evidence = workspace.intake.add_evidence(
            case_id,
            evidence_number=number,
            display_name=request.display_name.strip() or path.name or lexical,
            source_type=request.source_type,
            path=lexical,
            size_bytes=size,
            hash_verify=request.verify_hash,
            hash_expected=request.expected_hash.strip().lower() if request.verify_hash else "",
            hash_status=status,
            hash_message=message,
            actor=_actor(request.actor, str(case["examiner"])),
        )
    except CaseDatabaseError as exc:
        raise _case_error(exc) from exc
    except sqlite3.IntegrityError as exc:
        raise _integrity_conflict(exc) from exc
    if status == "hashing":
        workspace.start_hash(
            case_id=case_id, citation_id=str(evidence["citation_id"]), path=path,
            expected=request.expected_hash,
        )
    if telemetry.is_recording():
        # run_readiness reads the evidence header: only worth it when the event is written.
        telemetry.record(
            "evidence_added",
            {
                "input_kind": evidence_input_kind(request.source_type, path),
                "size_bucket": telemetry.size_bucket(size),
                "format_supported": run_readiness(path)[0],
            },
            case_id=case_id,
        )
    return {"command": "case.evidence.add", "evidence": {**workspace.present_evidence(evidence), "runs": []}}


_REHASH_LOCK = threading.Lock()


def restart_evidence_hash(workspace: CaseWorkspace, case_id: str, citation_id: str, actor: str) -> dict[str, Any]:
    """Hash a stored file evidence item again."""
    case = case_or_404(workspace, case_id)
    try:
        current = workspace.intake.get_evidence(case_id, citation_id)
    except CaseDatabaseError as exc:
        raise _case_error(exc) from exc
    path = Path(checked_local_path(str(current["path"]), label="증거", confine_to_analysis_roots=True))
    if not path.is_file():
        raise HTTPException(status_code=422, detail="파일 증거만 해시를 계산할 수 있습니다 (폴더·없는 경로 제외)")
    actor_name = _actor(actor, str(case["examiner"]))
    # WHY: check-then-start is one step, so two requests for an evidence row left `hashing` cannot both pass the check.
    with _REHASH_LOCK:
        if workspace.hash_running(citation_id):
            raise HTTPException(status_code=409, detail="이미 해시를 계산하고 있습니다")
        try:
            # WHY: a worker of this server that recorded no outcome leaves the evidence row `hashing`; the console shows
            # it as interrupted, and restart_hash refused it (409) until a server restart stored `interrupted`.
            interrupted = workspace.present_evidence(
                workspace.intake.get_evidence(case_id, citation_id)
            ).get("hash_status") == "interrupted"
            evidence = workspace.intake.restart_hash(case_id, citation_id, actor=actor_name, interrupted=interrupted)
        except CaseDatabaseError as exc:
            raise _case_error(exc) from exc
        workspace.start_hash(case_id=case_id, citation_id=citation_id, path=path,
                             expected=str(evidence.get("hash_expected") or ""))
    return {"command": "case.evidence.hash", "evidence": workspace.present_evidence(evidence)}


def register_evidence_routes(router: APIRouter, store: RunJobStore, workspace: CaseWorkspace) -> None:
    """Add, hash, check and list a case's evidence."""

    @router.post("/api/cases/{case_id}/evidence", status_code=201)
    def add_evidence(case_id: str, request: CaseEvidenceCreateRequest) -> dict[str, Any]:
        return register_evidence(workspace, case_id, request)

    @router.post("/api/cases/{case_id}/evidence/{citation_id}/hash", status_code=202)
    def rehash_evidence(case_id: str, citation_id: str, actor: str = Query("", max_length=200)) -> dict[str, Any]:
        """Hash (again) a file evidence item: after a restart (`interrupted`), a failure, or never asked.

        The stored path is checked against the server roots of *now* (``RAPIDTRIAGE_ANALYSIS_ROOTS``,
        422 like a case run): a server restarted with narrower roots never reads outside them.
        """
        return restart_evidence_hash(workspace, case_id, citation_id, actor)

    @router.post("/api/cases/evidence-check")
    def check_evidence(request: CaseEvidenceCheckRequest) -> dict[str, Any]:
        """Pre-check one evidence path before anything is saved: path policy, kind, runnable.

        ``source_type`` = the registration kind for the path (``raw`` for a raw-image adapter path),
        so the kind the check reports is one ``POST /api/cases/{id}/evidence`` accepts.
        """
        try:
            lexical = checked_local_path(request.path, label="증거", confine_to_analysis_roots=True)
            path = Path(lexical)
            if request.source_type:
                validate_evidence_kind(path, request.source_type)
            elif not path.exists():
                raise HTTPException(status_code=422, detail=f"증거 경로가 없습니다: {path}")
        except HTTPException as exc:
            return {"command": "case.evidence.check", "path": request.path, "ok": False, "problem": str(exc.detail),
                    "runnable": False, "run_blocked_reason": ""}
        runnable, reason = run_readiness(path)
        return {"command": "case.evidence.check", "path": lexical, "ok": True, "problem": "",
                "source_type": infer_source_type(path), "runnable": runnable, "run_blocked_reason": reason}

    @router.get("/api/cases/{case_id}/evidence")
    def list_evidence(case_id: str, request: Request) -> dict[str, Any]:
        case_or_404(workspace, case_id)
        access = request_case_access(request)
        evidence = evidence_with_runs(store, workspace, case_id, access.listed_runs if access else None)
        return {"command": "case.evidence.list", "case_id": case_id, "evidence": evidence, "count": len(evidence)}
