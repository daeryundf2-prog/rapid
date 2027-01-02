"""Run-scoped, opt-in local transcription for the existing media viewer."""
from __future__ import annotations

import hashlib
import json
import mimetypes
import os
from pathlib import Path
from typing import Annotated, Literal, cast
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from dashcam_tools import offline_stt

from ...core.jobs import RunJobStore
from .analyses import AnalysisRowRef, analysis_row_ref
from .evidence_response import EvidencePath
from .helpers import (
    allowed_source_roots,
    get_job,
    resolve_allowed_source_file,
    run_output_dir_or_none,
    served_run_output_dir,
)


def _media_source(store: RunJobStore, run_id: str, path: str, row_ref: AnalysisRowRef) -> Path:
    source = resolve_allowed_source_file(store, run_id, path, **row_ref)
    if not (mimetypes.guess_type(source.name)[0] or "").startswith(("audio/", "video/")):
        raise HTTPException(status_code=422, detail="오디오 또는 영상 원본만 받아쓸 수 있습니다")
    return source


def _result_path(output: Path, source: Path) -> Path:
    folder = output / "machine-transcripts"
    key = hashlib.sha256(os.fsencode(source)).hexdigest()
    path = folder / f"{key}.json"
    if folder.is_symlink() or path.is_symlink():
        raise HTTPException(status_code=403, detail="연결된 경로에서 받아쓰기 결과를 읽거나 쓰지 않습니다")
    return path


def _read_current(output: Path | None, source: Path) -> offline_stt.Transcript | None:
    if output is None:
        return None
    path = _result_path(output, source)
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
        revision = offline_stt.source_revision(source)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=409, detail="저장된 받아쓰기 결과를 읽을 수 없습니다. 다시 받아쓰세요") from exc
    if not isinstance(result, dict) or result.get("source_revision") != list(revision):
        return None
    result["note"] = offline_stt.REVIEW_NOTE
    result["machine_generated"] = True
    return cast("offline_stt.Transcript", result)


def register_transcript_routes(router: APIRouter, store: RunJobStore) -> None:
    @router.get("/api/runs/{run_id}/source-transcript")
    def source_transcript(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
    ) -> dict[str, object]:
        source = _media_source(store, run_id, path, row_ref)
        output = run_output_dir_or_none(get_job(store, run_id))
        job = offline_stt.running()
        return {
            "tinyasr": offline_stt.tinyasr_status(),
            "ffmpeg": offline_stt.ffmpeg_ready(),
            "running": {"here": job.source == source, "seconds": job.seconds} if job else None,
            "transcript": _read_current(output, source),
        }

    @router.post("/api/runs/{run_id}/source-transcript")
    def transcribe_source(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        language: Literal["ko", "auto"] = "ko",
    ) -> dict[str, object]:
        source = _media_source(store, run_id, path, row_ref)
        output = served_run_output_dir(get_job(store, run_id))
        try:
            return dict(offline_stt.transcribe(source, _result_path(output, source), language))
        except offline_stt.SpeechError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc

    @router.post("/api/runs/{run_id}/source-transcript-cancel")
    def cancel_transcript(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
    ) -> dict[str, bool]:
        source = _media_source(store, run_id, path, row_ref)
        job = offline_stt.running()
        stopping = job is not None and job.source == source
        if job and stopping:
            job.cancel()
        return {"stopping": stopping}

    @router.post("/api/runs/{run_id}/source-transcript-model")
    def download_transcript_model(run_id: str) -> dict[str, str]:
        job = get_job(store, run_id)
        if job.summary is None:
            raise HTTPException(status_code=409, detail="완료된 처리 작업에서 모델을 내려받을 수 있습니다")
        root = offline_stt.model_dir()
        if any(root.is_relative_to(place) for place in allowed_source_roots(job.summary, job=job, evidence_only=True)):
            raise HTTPException(status_code=403, detail="증거 폴더 안에 모델을 내려받을 수 없습니다")
        try:
            offline_stt.install_tinyasr_models(root)
        except offline_stt.SpeechError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
        return {"tinyasr": "ready"}

    @router.get("/api/runs/{run_id}/source-transcript-report")
    def download_transcript_report(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
    ) -> Response:
        source = _media_source(store, run_id, path, row_ref)
        output = run_output_dir_or_none(get_job(store, run_id))
        transcript = _read_current(output, source)
        if transcript is None:
            raise HTTPException(status_code=404, detail="이 원본의 최신 받아쓰기 결과가 없습니다")
        try:
            report = offline_stt.render_transcript_report(transcript)
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=409, detail="저장된 받아쓰기 결과가 손상되었습니다. 다시 받아쓰세요") from exc
        return Response(
            report,
            media_type="text/plain",
            headers={
                "Content-Disposition": f"attachment; filename*=UTF-8''{quote(source.name + '.transcript.txt', safe='')}",
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
                "X-RapidTriage-SHA256": hashlib.sha256(report.encode("utf-8")).hexdigest(),
            },
        )
