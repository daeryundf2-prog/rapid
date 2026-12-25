"""Refuse a write that names places in output files the caller did not see."""

from __future__ import annotations

from collections.abc import Mapping

from fastapi import HTTPException

from ...core.case_db.output_contents import output_contents, outputs_id
from ...core.jobs import RunJob

OUTPUTS_CHANGED = (
    "이 화면을 연 뒤 처리 결과 파일이 바뀌어, 화면의 행과 저장될 행이 같은 증거인지 확인할 수 없습니다. "
    "판정을 저장하지 않았습니다. 화면을 새로 고친 뒤 다시 판정하세요."
)


def run_outputs_id(job: RunJob) -> str:
    """One mark for what the run's row outputs hold now."""
    outputs = job.summary.get("outputs") if job.summary is not None else None
    return outputs_id(output_contents(outputs if isinstance(outputs, Mapping) else {}))


def refuse_other_outputs(job: RunJob, seen: str | None) -> None:
    """409 when the output files are not the ones the caller read its rows from (``seen``; empty: not told)."""
    if seen and run_outputs_id(job) != seen:
        raise HTTPException(status_code=409, detail=OUTPUTS_CHANGED)
