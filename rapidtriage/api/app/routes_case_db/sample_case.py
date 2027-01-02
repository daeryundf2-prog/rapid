"""The sample case route."""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi import APIRouter, HTTPException

from ....core.jobs import RunControlConflict, RunJobStore, RunOutputDirBusy
from ....core.local_paths import ANALYSIS_OUTPUT_ROOTS_ENV, configured_root_entries
from ....core.run import RunModeError
from ....core.sample_case import (
    DEFAULT_SAMPLE_DIR,
    SampleCaseError,
    run_sample_workflow,
)
from ..case_workspace import checked_output_path
from ..helpers import server_actor
from ..models import SampleCaseRunRequest


def create_sample_run(store: RunJobStore, request: SampleCaseRunRequest) -> dict[str, object]:
    """Build the sample case, analyse it and register the run."""
    # The sample folder is output: under the output roots, never in evidence
    # (422). With the output roots set the default is the first one's sample
    # folder. ``overwrite`` only ever replaces an earlier sample folder.
    output_roots = configured_root_entries(ANALYSIS_OUTPUT_ROOTS_ENV)
    if request.output_dir:
        output_dir = Path(checked_output_path(request.output_dir, label="샘플 출력 폴더"))
    elif output_roots:
        output_dir = Path(checked_output_path(os.path.join(output_roots[0], DEFAULT_SAMPLE_DIR), label="샘플 출력 폴더"))
    else:
        output_dir = Path.home() / ".rapidtriage" / "sample-case"
    try:
        # Rebuilding a sample replaces its whole folder, before the import check.
        busy = store.busy_output_dir_job(output_dir / "run-output")
        if busy:
            raise RunOutputDirBusy(busy)
        store.check_output_replacement(output_dir / "run-output")
        sample_payload = run_sample_workflow(
            output_dir,
            mode=request.mode,
            overwrite=request.overwrite,
            read_only=request.read_only,
        )
        job = store.import_completed_run(Path(str(sample_payload["run"]["output_dir"])), owner=server_actor())
        return {
            "command": "sample-case.run",
            "sample": sample_payload,
            "run": job.to_dict(include_summary=True),
        }
    except (RunOutputDirBusy, RunControlConflict) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (SampleCaseError, RunModeError, OSError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def register_sample_case_routes(router: APIRouter, store: RunJobStore) -> None:
    """The sample case run."""

    @router.post("/api/sample-case/run", status_code=201)
    def run_sample_case(request: SampleCaseRunRequest) -> dict[str, object]:
        return create_sample_run(store, request)
