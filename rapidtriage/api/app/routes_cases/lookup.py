"""Case records as the API answers them, and the errors shared by the case routes."""

from __future__ import annotations

import sqlite3

from fastapi import HTTPException

from ....core.case_db.base import CaseDatabaseError
from ....core.case_db.intake import CaseConflictError, CaseNotFoundError
from ....core.jobs import RunJobStore
from ..case_workspace import CaseWorkspace, run_brief
from ..helpers import resolve_request_reviewer

#: Korean field names for 422 bodies on these routes (factory exception handler).
CASE_FIELD_LABELS = {
    "case_number": "사건 번호",
    "name": "사건명",
    "case_type": "사건 유형",
    "examiner": "분석관",
    "requester": "의뢰처",
    "organization": "소속",
    "description": "설명",
    "case_root": "케이스 폴더",
    "status": "상태",
    "evidence_number": "증거 번호",
    "display_name": "표시 이름",
    "source_type": "증거 종류",
    "path": "증거 경로",
    "verify_hash": "해시 검증",
    "expected_hash": "기대 해시",
    "evidence_citation_id": "증거 인용 ID",
    "run_id": "처리 ID",
    "text": "메모 내용",
    "author": "작성자",
    "actor": "작업자",
    "mode": "처리 모드",
    "root": "증거 경로",
    "output_dir": "출력 폴더",
    "limit": "개수(limit)",
    "force": "강제 연결",
    "force_reason": "강제 연결 사유",
}


def _case_error(exc: CaseDatabaseError) -> HTTPException:
    if isinstance(exc, CaseNotFoundError):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, CaseConflictError):
        return HTTPException(status_code=409, detail=str(exc))
    return HTTPException(status_code=422, detail=str(exc))


def _integrity_conflict(exc: sqlite3.IntegrityError) -> HTTPException:
    """A unique index caught a concurrent duplicate the pre-check missed."""
    return HTTPException(status_code=409, detail=f"같은 번호가 이미 등록되었습니다. 목록을 새로 읽으세요 ({exc})")


def _actor(explicit: str, fallback: str = "") -> str:
    return resolve_request_reviewer(explicit) or fallback.strip()


def case_or_404(workspace: CaseWorkspace, case_id: str) -> dict[str, object]:
    try:
        return workspace.intake.get_case(case_id)
    except CaseDatabaseError as exc:
        raise _case_error(exc) from exc


def visible_snapshots(workspace: CaseWorkspace, case_id: str, visible_runs: frozenset[str] | None) -> list[dict[str, object]]:
    snapshots = workspace.intake.list_snapshots(case_id)
    return snapshots if visible_runs is None else [snap for snap in snapshots if snap["run_id"] in visible_runs]


def evidence_with_runs(store: RunJobStore, workspace: CaseWorkspace, case_id: str, visible_runs: frozenset[str] | None = None) -> list[dict[str, object]]:
    evidence = [workspace.present_evidence(item) for item in workspace.intake.list_evidence(case_id)]
    snapshots = visible_snapshots(workspace, case_id, visible_runs)
    for item in evidence:
        item["runs"] = [
            {**run_brief(store, str(snap["run_id"])), "captured_at": snap["captured_at"]}
            for snap in snapshots
            if snap["evidence_citation_id"] == item["citation_id"]
        ]
    return evidence


def case_detail(store: RunJobStore, workspace: CaseWorkspace, case: dict[str, object], visible_runs: frozenset[str] | None = None) -> dict[str, object]:
    case_id = str(case["case_id"])
    evidence = evidence_with_runs(store, workspace, case_id, visible_runs)
    counts = workspace.intake.case_counts([case_id])[case_id]
    if visible_runs is not None:
        counts["run_count"] = len(visible_snapshots(workspace, case_id, visible_runs))
    return {**case, **counts, "received": workspace.intake.is_received(case_id), "evidence": evidence}
