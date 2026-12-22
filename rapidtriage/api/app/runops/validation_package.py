"""Run validation package, its audit record and the commercial readiness payload."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from fastapi import HTTPException

from ....core.audit import audit_path_for, write_audit_record
from ....core.jobs import RunJobStore
from ..constants import DEFAULT_INTERNAL_VALIDATION_PACKAGE
from ..helpers import (
    default_case_path,
    default_run_validation_package_path,
    get_job,
    run_not_finished_message,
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
    commercial_readiness_focus_item,
    commercial_readiness_validation_package_mode,
    commercial_readiness_validation_package_profile,
)


def build_run_validation_package(store: RunJobStore, run_id: str) -> dict[str, object]:
    job = get_job(store, run_id)
    if job.summary is None:
        raise HTTPException(status_code=409, detail=run_not_finished_message(job))
    summary = job.summary
    output_dir = served_run_output_dir(job)
    case_path = default_case_path(store, run_id)
    generated_at = dt.datetime.now(dt.timezone.utc).isoformat()
    source_integrity = build_run_validation_source_integrity(summary)
    output_hashes = build_run_validation_output_hashes(summary, output_dir=output_dir)
    review_status = build_run_validation_review_status(case_path)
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
        json.dumps(package_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        **package_core,
        "generated_at": generated_at,
        "output_path": str(default_run_validation_package_path(store, run_id)),
        "package_manifest_hash": manifest_hash,
    }


def build_commercial_readiness_api_payload(
    report: Mapping[str, object],
    *,
    next_gate: str,
    limit: int,
    validation_package_path: Path | None = None,
    include_internal_validation: bool = False,
) -> dict[str, object]:
    maturity_summary = report.get("maturity_gate_summary") if isinstance(report.get("maturity_gate_summary"), Mapping) else {}
    gate_counts = maturity_summary.get("gate_counts") if isinstance(maturity_summary.get("gate_counts"), Mapping) else {}
    blocker_separation = (
        report.get("blocker_separation_profile")
        if isinstance(report.get("blocker_separation_profile"), Mapping)
        else {}
    )
    blocker_summary = (
        blocker_separation.get("summary")
        if isinstance(blocker_separation.get("summary"), Mapping)
        else {}
    )
    items = [item for item in report.get("all_items", []) if isinstance(item, Mapping)]
    normalized_next_gate = next_gate.strip()
    if normalized_next_gate.lower() == "priority":
        focused_source = [item for item in report.get("priority_work_plan", []) if isinstance(item, Mapping)]
    else:
        focused_source = [
            item
            for item in items
            if str(item.get("next_required_gate") or "") == normalized_next_gate
        ]
    focused_items = [
        commercial_readiness_focus_item(item)
        for item in focused_source[: max(limit, 0)]
    ]
    return {
        "command": "commercial-readiness",
        "api_profile": {
            "profile_version": "commercial-readiness-gui-gate-v1",
            "gui_binding": "commercial-readiness-gate",
            "claim_policy": "do-not-claim-commercial-parity-when-commercial_claim_allowed-is-false",
            "default_next_gate": "commercial_grade",
            "validation_package_mode": commercial_readiness_validation_package_mode(
                validation_package_path,
                include_internal_validation=include_internal_validation,
            ),
            "internal_validation_package_available": DEFAULT_INTERNAL_VALIDATION_PACKAGE.is_file(),
        },
        "generated_at": report.get("generated_at"),
        "status": report.get("status"),
        "release_claim": report.get("release_claim"),
        "commercial_claim_allowed": bool(report.get("commercial_claim_allowed")),
        "readiness_score": int(report.get("readiness_score") or 0),
        "item_count": int(report.get("item_count") or 0),
        "commercial_ready_count": int(report.get("commercial_ready_count") or 0),
        "non_commercial_count": int(report.get("non_commercial_count") or 0),
        "maturity_gate_summary": maturity_summary,
        "gate_counts": gate_counts,
        "validation_evidence_summary": report.get("validation_evidence_summary", {}),
        "mac_first_evidence_summary": report.get("mac_first_evidence_summary", {}),
        "validation_package": commercial_readiness_validation_package_profile(validation_package_path),
        "blocker_separation_summary": blocker_summary,
        "focused_next_gate": normalized_next_gate,
        "focused_limit": limit,
        "focused_items": focused_items,
        "operator_guidance": list(report.get("operator_guidance", []))[:6]
        if isinstance(report.get("operator_guidance"), list)
        else [],
        "workbench_actions": [
            {
                "id": "open-validation-package",
                "label": "Open run validation package",
                "required_before_claim": True,
            },
            {
                "id": "attach-trusted-diff",
                "label": "Attach trusted-tool diff / known-answer evidence",
                "required_before_claim": True,
            },
            {
                "id": "rerun-commercial-readiness",
                "label": "Rerun commercial-readiness after evidence is attached",
                "required_before_claim": True,
                "command": "rapidtriage commercial-readiness --validation-package <package.json> --json",
            },
        ],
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
