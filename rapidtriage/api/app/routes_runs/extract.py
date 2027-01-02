"""Routes that extract selected rows' source files and serve the archive."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import re
import shutil
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from ....core.case_db.run_locator import canonical_run_case
from ....core.evidence_display import EvidenceDisplay
from ....core.extract import DEFAULT_EXTRACT_MANIFEST_NAME, ExtractError, run_extract
from ....core.extract_zip import (
    EXTRACT_ZIP_MAX_BYTES,
    ExtractZipError,
    single_extract_file,
    verified_extract_zip,
)
from ....core.jobs import RunJobStore, confined_run_output_dir
from ....core.local_paths import lexically_within, names_remote_or_device
from ....core.moved_run import evidence_locator
from ..analyses import ANALYSIS_RUNNER, RunScope, analysis_directory, run_scope
from ..analysis_kinds import SELECTION_EXPORT_KIND
from ..finished_runs import get_finished_job
from ..helpers import (
    allowed_source_roots,
    full_evidence_path,
    served_run_output_dir,
    server_actor,
)
from ..models import RunExtractRequest, SelectionExportRequest

EXTRACT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _extract_items(
    request: RunExtractRequest, roots: Sequence[Path], locate: Callable[[str], str]
) -> tuple[list[dict[str, object]], dict[str, list[dict[str, str]]]]:
    """The files to extract and the selected records per file; a path outside ``roots`` is a 403."""
    items: list[dict[str, object]] = []
    requested: dict[str, list[dict[str, str]]] = {}
    if sum(len(row.requested_records) for row in request.rows) > 10000:
        raise HTTPException(status_code=422, detail="선택 행은 한 번에 10,000개까지 가능합니다.")
    for row in request.rows:
        # WHY: a path in an evidence row is compared by its spelling first and looked up only below a root of the run.
        path = locate(row.path)
        local = not names_remote_or_device(path) or any(lexically_within(path, str(root)) for root in roots)
        try:
            resolved = Path(path).resolve() if local else None
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if resolved is None or not any(resolved.is_relative_to(root) for root in roots):
            raise HTTPException(
                status_code=403,
                detail=f"path is outside the run's allowed source roots: {row.path}",
            )
        item: dict[str, object] = {"path": str(resolved)}
        if row.requested_records:
            requested.setdefault(str(resolved), []).extend(r.model_dump() for r in row.requested_records)
        if row.locator:
            item["locator"] = row.locator
        items.append(item)
    return items, requested


def _new_extract_folder(parent: Path, name: str) -> Path:
    """A folder of its own for one extraction: ``name``, or ``name-2``, ``name-3`` when it is taken."""
    parent.mkdir(parents=True, exist_ok=True)
    folder = parent / name
    number = 1
    while True:
        try:
            folder.mkdir()
            return folder
        except FileExistsError:
            # WHY: two requests of one clock tick get the same name; sharing the folder replaced the first evidence record.
            number += 1
            folder = parent / f"{name}-{number}"


def extract_rows(store: RunJobStore, run_id: str, request: RunExtractRequest) -> dict[str, Any]:
    """Copy the selected rows' source files into a new ``<output>/extract/<name>`` folder."""
    job = get_finished_job(store, run_id)
    output_dir = served_run_output_dir(job)
    roots = allowed_source_roots(job.summary, job=job)
    rows = [row.model_copy(update={"path": full_evidence_path(job, row.path)}) for row in request.rows]
    items, requested = _extract_items(request.model_copy(update={"rows": rows}), roots, evidence_locator(job.summary))
    name = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    if request.output_name:
        if not EXTRACT_NAME_PATTERN.fullmatch(request.output_name):
            raise HTTPException(
                status_code=400,
                detail="output_name may only contain letters, digits, '.', '_' and '-'",
            )
        name = f"{request.output_name}-{name}"
    target = _new_extract_folder(output_dir / "extract", name)
    name = target.name
    run_request = job.request
    try:
        manifest = run_extract(
            output_dir,
            target,
            payload={"command": "files", "candidates": items},
            read_only=bool(run_request and run_request.read_only),
            max_extract_size_bytes=int(run_request.max_extract_size_bytes) if run_request else 0,
            max_file_count=int(run_request.max_file_count) if run_request else 0,
        )
    except ExtractError as exc:
        with contextlib.suppress(OSError):
            target.rmdir()
        raise HTTPException(status_code=400, detail=str(exc))
    except OSError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    if not manifest["entries"] and (unread := next((entry for entry in manifest["skipped"] if entry["reason"] == "unreadable"), None)):
        shutil.rmtree(target, ignore_errors=True)
        raise HTTPException(status_code=404, detail=f"원본 파일을 읽지 못해 추출하지 않았습니다: {unread['detail']}")
    display = EvidenceDisplay.for_run(job.summary or {})
    for name_of_list in ("entries", "skipped"):
        manifest[name_of_list] = [{"evidence_path": display.show(entry["original_path"]), **entry} for entry in manifest[name_of_list]]
    if requested:
        manifest["run_id"] = run_id
        manifest["case_id"] = canonical_run_case(job.summary, run_id)[1]
        manifest["requested_records_basis"] = "client selection, not verified source offsets; whole files"
        for entry in [*manifest["entries"], *manifest["skipped"]]:
            entry["requested_records"] = requested.get(entry["original_path"], [])
    # Who exported originals (the server's actor; GAP-5); the manifest is the export's record.
    manifest["requested_by"] = server_actor() or "local-user"
    (target / DEFAULT_EXTRACT_MANIFEST_NAME).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8", errors="backslashreplace"
    )
    manifest["name"] = name
    manifest["download_url"] = f"/api/runs/{run_id}/extract/{name}/file"
    return manifest


def _selection_state(scope: RunScope, state: Mapping[str, object] | None) -> dict[str, object]:
    """What the console shows of one export job; 404 for any other job."""
    if state is None or state.get("kind") != SELECTION_EXPORT_KIND:
        raise HTTPException(status_code=404, detail="내보내기 작업을 찾을 수 없습니다")
    shown = {key: state.get(key) for key in ("status", "error", "progress", "summary")}
    return {"run_id": scope.run_id, "export_id": state["analysis_id"], **shown}


def _register_selection_routes(router: APIRouter, store: RunJobStore, owner: object | None) -> None:
    """The background export of selected rows."""

    @router.post("/api/runs/{run_id}/selection-export", status_code=202)
    def create_selection_export(run_id: str, request: SelectionExportRequest) -> dict[str, object]:
        """선택한 행을 원본 파일 정보와 함께 XLSX·CSV·HTML·JSON으로 내보내는 작업을 시작합니다(원본 파일을 함께 넣으면 ZIP)."""
        scope = run_scope(store, run_id)
        actor = server_actor() or "local-user"
        state = ANALYSIS_RUNNER.submit(scope, SELECTION_EXPORT_KIND, request.model_dump(), owner=owner, requested_by=actor)
        return _selection_state(scope, state)

    @router.get("/api/runs/{run_id}/selection-export/{export_id}")
    def get_selection_export(run_id: str, export_id: str) -> dict[str, object]:
        """Progress and result of one export job."""
        scope = run_scope(store, run_id, require_ready=False)
        return _selection_state(scope, _job_state(scope, export_id))

    @router.post("/api/runs/{run_id}/selection-export/{export_id}/cancel")
    def cancel_selection_export(run_id: str, export_id: str) -> dict[str, object]:
        scope = run_scope(store, run_id, require_ready=False)
        _selection_state(scope, _job_state(scope, export_id))
        return _selection_state(scope, ANALYSIS_RUNNER.cancel(scope.output_dir, export_id, by=server_actor()))


def _job_state(scope: RunScope, export_id: str) -> dict[str, object] | None:
    return ANALYSIS_RUNNER.load_state(scope.output_dir, analysis_directory(scope.output_dir, export_id).name)


def register_extract_routes(router: APIRouter, store: RunJobStore, owner: object | None = None) -> None:
    """Extraction of selected rows' source files and the export of selected rows."""
    _register_selection_routes(router, store, owner)

    @router.post("/api/runs/{run_id}/extract")
    def extract_run_rows(run_id: str, request: RunExtractRequest) -> dict[str, Any]:
        return extract_rows(store, run_id, request)


    @router.get("/api/runs/{run_id}/extract/{name}/file")
    def download_run_extract(run_id: str, name: str) -> FileResponse:
        job = get_finished_job(store, run_id)
        if name in {".", ".."} or not EXTRACT_NAME_PATTERN.fullmatch(name):
            raise HTTPException(status_code=400, detail="invalid extract name")
        try:
            base = confined_run_output_dir(job) / "extract"
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        folder = base / name
        # Only an extract folder directly under ``<output>/extract`` (never the run output itself).
        # WHY: ``base`` sits on the resolved output folder, so an ``extract`` link out of the run's artifact folder never matches.
        if not folder.is_dir() or folder.is_symlink() or folder.resolve().parent != base:
            raise HTTPException(status_code=404, detail="extract not found")
        try:
            single = single_extract_file(folder, max_bytes=EXTRACT_ZIP_MAX_BYTES)
            if single is not None:
                return FileResponse(single, filename=f"{name}{single.suffix}")
            archive = verified_extract_zip(folder, max_bytes=EXTRACT_ZIP_MAX_BYTES)
        except ExtractZipError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
        return FileResponse(archive, filename=f"{name}.zip", media_type="application/zip")
