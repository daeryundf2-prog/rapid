"""Lookup of a run whose outputs are complete."""

from __future__ import annotations

from fastapi import HTTPException

from ...core.jobs import RunJob, RunJobStore
from .helpers import get_job, run_not_finished_message


def get_finished_job(store: RunJobStore, run_id: str) -> RunJob:
    """The run when it has a summary; 404 when unknown, 409 while it is unfinished."""
    job = get_job(store, run_id)
    if job.summary is None:
        raise HTTPException(status_code=409, detail=run_not_finished_message(job))
    return job
