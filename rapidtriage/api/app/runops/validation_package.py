"""Run validation package and its audit record."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from fastapi import HTTPException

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
from .submission import load_run_review_payload


def build_run_validation_package(store: RunJobStore, run_id: str) -> dict[str, object]:
    job = get_finished_job(store, run_id)
    summary = job.summary
    output_dir = served_run_output_dir(job)
    case_path = default_case_path(store, run_id)
    generated_at = dt.datetime.now(dt.timezone.utc).isoformat()
    source_integrity = build_run_validation_source_integrity(summary)
    output_hashes = build_run_validation_output_hashes(summary, output_dir=output_dir)
    try:
        review_payload: dict[str, object] | None = load_run_review_payload(store, run_id)
        review_error = ""
    except HTTPException as exc:
        # WHY: an unreadable case review is recorded as a package limitation, as an unreadable
        # rapidtriage-case.json always was, instead of refusing the evidence validation package.
        review_payload, review_error = None, str(exc.detail)
    review_status = build_run_validation_review_status(case_path, review_payload, error=review_error)
    warning_inventory = build_run_validation_warning_inventory(summary)
    diff_inventory = build_run_validation_diff_inventory(summary)
    diff_attached = bool(diff_inventory.get("attached"))
    diff_pass_count = int(diff_inventory.get("usn_state_replay_diff_pass_count") or 0)
    trusted_diff_blocker = ""
    if not diff_attached:
        trusted_diff_blocker = "trusted-tool-diffs-not-attached"
    elif diff_pass_count <= 0:
        trusted_diff_blocker = "trusted-tool-diff-pass-not-established"
    passed_validation_check_ids = [
        "run-command-and-request-recorded",
        "source-integrity-or-limitation-recorded",
        "output-hash-manifest-recorded",
        "parser-warning-inventory-recorded",
        "review-status-inventory-recorded",
        "package-manifest-hash-recorded",
    ]
    if diff_attached:
        passed_validation_check_ids.append("trusted-tool-diff-output-attached")
    if diff_pass_count > 0:
        passed_validation_check_ids.append("trusted-tool-diff-pass-recorded")
    failed_validation_check_ids = [
        item
        for item in [
            trusted_diff_blocker,
            "independent-review-not-attached",
            "real-case-validation-transcripts-required",
        ]
        if item
    ]
    commercial_grade_blockers = [
        item
        for item in [
            trusted_diff_blocker,
            "independent-review-not-attached",
            "operator-signed-validation-transcripts-required",
        ]
        if item
    ]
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
        "immediate_queue_item": 9,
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
        "implemented_controls": {
            "command_inventory": True,
            "source_hashes_or_limitation": True,
            "output_hash_manifest": bool(output_hashes["items"]) or bool(output_hashes["missing"]),
            "parser_warning_inventory": True,
            "reviewer_status_inventory": True,
            "diff_result_inventory": True,
            "trusted_diff_attached": diff_attached,
            "trusted_diff_pass_recorded": diff_pass_count > 0,
            "package_manifest_hash": True,
            "independent_review_attached": False,
        },
        "functional_priority_profile": {
            "queue_item_number": 9,
            "batch_id": "functional-priority-001-010",
            "component": "run-validation-package",
            "status": "implemented-usable-external-validation-required",
            "passed_validation_check_ids": passed_validation_check_ids,
            "failed_validation_check_ids": failed_validation_check_ids,
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": commercial_grade_blockers,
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
