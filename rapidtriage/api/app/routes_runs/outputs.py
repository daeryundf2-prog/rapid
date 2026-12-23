"""Routes for a run's summary, output files, tree, dashboard and notes."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from ....core.evidence_display import EvidenceDisplay
from ....core.jobs import RunJobStore
from ..dashboard import (
    build_run_briefing,
    build_run_dashboard,
    notes_output_dir,
    read_case_notes,
    write_case_notes,
)
from ..finished_runs import get_finished_job
from ..helpers import (
    default_case_path,
    enrich_summary_counts,
    get_job,
    get_output_path,
    server_actor,
)
from ..models import RunCaseNotesRequest
from ..runops import build_run_output_preview
from ..tree import build_run_tree


def register_result_routes(router: APIRouter, store: RunJobStore) -> None:
    """Summary, capabilities and the raw output files of a run."""

    @router.get("/api/runs/{run_id}/summary")
    def get_run_summary(run_id: str) -> dict[str, object]:
        job = get_finished_job(store, run_id)
        try:
            case_path = default_case_path(store, run_id)
        except HTTPException:
            case_path = None
        return enrich_summary_counts(job.summary, case_path=case_path)


    @router.get("/api/runs/{run_id}/outputs/{output_name}")
    def get_run_output(run_id: str, output_name: str) -> dict[str, object]:
        try:
            return store.read_output(run_id, output_name)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업 출력을 찾을 수 없습니다")
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))


    @router.get("/api/runs/{run_id}/outputs/{output_name}/preview")
    def preview_run_output(run_id: str, output_name: str) -> dict[str, object]:
        path = get_output_path(store, run_id, output_name)
        return build_run_output_preview(run_id=run_id, output_name=output_name, output_path=path)


    @router.get("/api/runs/{run_id}/output-files")
    def get_run_output_files(run_id: str) -> dict[str, object]:
        try:
            return {"files": store.output_files(run_id)}
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))


    @router.get("/api/runs/{run_id}/outputs/{output_name}/file")
    def download_run_output(run_id: str, output_name: str) -> FileResponse:
        path = get_output_path(store, run_id, output_name)
        return FileResponse(path, filename=path.name)


def register_overview_routes(router: APIRouter, store: RunJobStore) -> None:
    """Tree, dashboard, briefing and case notes of a run."""

    @router.get("/api/runs/{run_id}/tree")
    def get_run_tree(run_id: str) -> dict[str, object]:
        return build_run_tree(store, run_id)


    @router.get("/api/runs/{run_id}/evidence-paths")
    def get_run_evidence_paths(run_id: str) -> dict[str, object]:
        """How the console shows the run's stored paths: ``{evidence, roots, recovered}`` (``core/evidence_display.py``).

        ``final`` is false while the run may still be extracting its evidence."""
        job = get_job(store, run_id)
        display = (
            EvidenceDisplay.for_run(job.summary)
            if job.summary is not None
            else EvidenceDisplay.for_unfinished_run(str(job.request.root), Path(job.output_dir() or job.request.root))
        )
        return {"run_id": run_id, "final": job.summary is not None, **display.console_view()}


    @router.get("/api/runs/{run_id}/dashboard")
    def get_run_dashboard(run_id: str) -> dict[str, object]:
        """접수 dashboard: run profile keywords, evidence source + partitions, export history."""
        return build_run_dashboard(store, run_id, get_job(store, run_id))


    @router.get("/api/runs/{run_id}/briefing")
    def get_run_briefing(run_id: str) -> dict[str, object]:
        """접수 브리핑: 특이사항·처리 문제 집계를 한국어 한 줄씩 요약(새 파싱 없음)."""
        return build_run_briefing(store, run_id, get_job(store, run_id))


    @router.get("/api/runs/{run_id}/case-notes")
    def get_run_case_notes(run_id: str) -> dict[str, object]:
        job = get_job(store, run_id)
        return {"run_id": run_id, **read_case_notes(notes_output_dir(job))}


    @router.put("/api/runs/{run_id}/case-notes")
    def put_run_case_notes(run_id: str, request: RunCaseNotesRequest) -> dict[str, object]:
        job = get_job(store, run_id)
        try:
            saved = write_case_notes(
                notes_output_dir(job),
                examiner=request.examiner.strip(),
                summary=request.summary.strip(),
                updated_by=server_actor(),
            )
        except OSError as exc:
            raise HTTPException(status_code=500, detail=str(exc))
        return {"run_id": run_id, **saved}
