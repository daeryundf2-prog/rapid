"""Run validation package and its audit record."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from ....core.audit import audit_path_for, write_audit_record
from ....core.jobs import RunJobStore
from ..finished_runs import get_finished_job
from ..helpers import (
    default_case_path,
    default_run_validation_package_path,
    get_job,
    served_run_output_dir,
)
from ..viewer_core import (
    build_run_validation_diff_inventory,
    build_run_validation_limitations,
    build_run_validation_output_hashes,
    build_run_validation_parser_execution,
    build_run_validation_review_status,
    build_run_validation_source_integrity,
    build_run_validation_warning_inventory,
)


def build_run_validation_package(store: RunJobStore, run_id: str) -> dict[str, object]:
    job = get_finished_job(store, run_id)
    summary = job.summary
    output_dir = served_run_output_dir(job)
    case_path = default_case_path(store, run_id)
    generated_at = dt.datetime.now(dt.timezone.utc).isoformat()
    source_integrity = build_run_validation_source_integrity(summary)
    output_hashes = build_run_validation_output_hashes(summary, output_dir=output_dir)
    review_status = build_run_validation_review_status(case_path)
    warning_inventory = build_run_validation_warning_inventory(summary)
    diff_inventory = build_run_validation_diff_inventory(summary)
    limitation_inventory = build_run_validation_limitations(
        source_integrity=source_integrity,
        output_hashes=output_hashes,
        warning_inventory=warning_inventory,
        diff_inventory=diff_inventory,
        review_status=review_status,
    )
    package_core: dict[str, object] = {
        "command": "run.validation-package",
        "profile_version": "run-validation-package-v1",
        "run_id": run_id,
        "job": {
            "status": job.status,
            "origin": job.origin,
            "created_at": job.created_at,
            "started_at": job.started_at,
            "completed_at": job.completed_at,
            "retry_of_run_id": job.retry_of_run_id,
            "retry_attempt": job.retry_attempt,
        },
        "request": job.request.to_dict(),
        "run_summary": {
            "mode": summary.get("mode"),
            "root": summary.get("root"),
            "scan_scope_root": summary.get("scan_scope_root"),
            "output_dir": str(output_dir),
            "generated_at": summary.get("generated_at"),
            "summary": summary.get("summary") if isinstance(summary.get("summary"), Mapping) else {},
        },
        "source_integrity": source_integrity,
        "output_hashes": output_hashes,
        "parser_execution": build_run_validation_parser_execution(job.to_dict(include_summary=False), summary),
        "warning_inventory": warning_inventory,
        "diff_inventory": diff_inventory,
        "review_status": review_status,
        "limitation_inventory": limitation_inventory,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(package_core, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")
    ).hexdigest()
    return {
        **package_core,
        "generated_at": generated_at,
        "output_path": str(default_run_validation_package_path(store, run_id)),
        "package_manifest_hash": manifest_hash,
    }


def write_run_validation_package_audit(store: RunJobStore, run_id: str, package_path: Path) -> None:
    job = get_job(store, run_id)
    input_files = [("run-summary", Path(str(job.summary["outputs"]["summary"])))] if job.summary else []
    case_path = default_case_path(store, run_id)
    if case_path.is_file():
        input_files.append(("case-json", case_path))
    write_audit_record(
        audit_path_for(package_path),
        command="run-validation-package",
        options={"run_id": run_id},
        input_files=input_files,
        output_files=[("run-validation-package", package_path)],
    )
