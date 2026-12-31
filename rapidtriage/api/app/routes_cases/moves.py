"""Routes of the case files: a case leaves this PC as one file, or comes in from another."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query

from ....core.case_db.base import CaseDatabaseError
from ....core.run.output_check import evidence_size_bytes
from ..case_moves import CaseMoves
from ..case_workspace import CaseWorkspace, checked_local_path, validate_evidence_kind
from ..models import (
    CaseFileExportRequest,
    CaseFileImportRequest,
    CaseFileInspectRequest,
    EvidenceLocateRequest,
)
from .lookup import _actor, _case_error, case_or_404


def register_move_routes(router: APIRouter, workspace: CaseWorkspace, moves: CaseMoves) -> None:
    @router.get("/api/cases/{case_id}/file")
    def case_file_plan(case_id: str, extracted: bool = Query(True), images: bool = Query(False)) -> dict[str, Any]:
        """What the file of this case would hold and how large it is; nothing is written."""
        case_or_404(workspace, case_id)
        return {"command": "case.file.plan", **moves.described(case_id, extracted=extracted, images=images)}

    @router.post("/api/cases/{case_id}/file", status_code=202)
    def export_case_file(case_id: str, request: CaseFileExportRequest) -> dict[str, Any]:
        case = case_or_404(workspace, case_id)
        actor = _actor(request.actor, str(case["examiner"]))
        return {"command": "case.file.export", "move": moves.export(case_id, path=request.path, extracted=request.extracted, images=request.images, actor=actor)}

    @router.post("/api/case-files/inspect")
    def inspect_case_file(request: CaseFileInspectRequest) -> dict[str, Any]:
        return {"command": "case.file.inspect", **moves.inspect(request.path)}

    @router.post("/api/case-files/import", status_code=202)
    def import_case_file(request: CaseFileImportRequest) -> dict[str, Any]:
        move = moves.receive(path=request.path, folder=request.folder, expected_sha256=request.expected_sha256, actor=_actor(request.actor))
        return {"command": "case.file.import", "move": move}

    @router.get("/api/case-files/current")
    def current_case_file() -> dict[str, Any]:
        return {"command": "case.file.state", "move": moves.state()}

    @router.delete("/api/case-files/current")
    def cancel_case_file() -> dict[str, Any]:
        moves.cancel()
        return {"command": "case.file.cancel", "move": moves.state()}

    @router.post("/api/cases/{case_id}/evidence/{citation_id}/place")
    def locate_evidence(case_id: str, citation_id: str, request: EvidenceLocateRequest) -> dict[str, Any]:
        """Name the place of an evidence item that came in with a case file."""
        case = case_or_404(workspace, case_id)
        path = checked_local_path(request.path, label="증거")
        found = next((item for item in workspace.intake.list_evidence(case_id) if item["citation_id"] == citation_id), None)
        if found is None:
            raise HTTPException(status_code=404, detail="증거를 찾을 수 없습니다")
        if not workspace.intake.is_received(case_id):
            raise HTTPException(status_code=422, detail="다른 PC에서 가져온 사건의 증거만 위치를 지정합니다")
        try:
            validate_evidence_kind(Path(path), str(found["source_type"]))
            size = evidence_size_bytes(Path(path)) if Path(path).is_file() else None
            if size is not None and found["size_bytes"] not in (None, size) and not request.confirmed:
                raise HTTPException(
                    status_code=409, detail=f"적힌 크기({found['size_bytes']:,}바이트)와 고른 파일의 크기({size:,}바이트)가 다릅니다. 다른 증거일 수 있습니다"
                )
            evidence = workspace.intake.locate_evidence(
                case_id, citation_id, path=path, actor=_actor(request.actor, str(case["examiner"])),
                found={"size_bytes": size, "size_recorded": found["size_bytes"]},
            )
        except CaseDatabaseError as exc:
            raise _case_error(exc) from exc
        except OSError as exc:
            raise HTTPException(status_code=422, detail="증거 경로를 읽을 수 없습니다") from exc
        return {"command": "case.evidence.locate", "evidence": workspace.present_evidence(evidence)}
