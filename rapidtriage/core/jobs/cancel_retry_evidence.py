"""Cancellation and retry manifest, validation plan and trusted diff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import TYPE_CHECKING

from ..forensic_accuracy import build_accuracy_gate
from .profiles import (
    job_partial_output_policy,
    job_retry_lineage_profile,
    job_transition_log_profile,
)
from .statuses import LONG_RUNNING_JOB_GAP_ID

if TYPE_CHECKING:
    from .records import RunJob


CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80 = "trusted-cancellation-retry-transition-diff-missing"
CANCELLATION_RETRY_REPORT_GRADE_VALIDATION_PLAN_VERSION = "cancellation-retry-report-grade-validation-plan-v1"
CANCELLATION_RETRY_REPORT_GRADE_BLOCKERS = [
    CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80,
    "parser-level-cooperative-cancellation-load-validation-required",
    "partial-output-cleanup-resume-validation-required",
    "idempotent-retry-output-validation-required",
    "long-running-parser-state-checkpoint-validation-required",
    "multi-platform-cancel-retry-validation-required",
]
CANCELLATION_RETRY_TRUSTED_TOOLS = {
    "cancellation-retry-transition-manifest",
    "job-store-transition-oracle",
    "long-running-job-control-export",
}


def cancellation_retry_assessment(job: RunJob, *, trusted_diff: Mapping[str, object] | None = None) -> dict[str, object]:
    manifest = cancellation_retry_manifest(cancellation_retry_manifest_source(job))
    retry_lineage = job_retry_lineage_profile(job)
    partial_output_policy = job_partial_output_policy(job)
    validation_plan = cancellation_retry_report_grade_validation_plan(
        job,
        manifest=manifest,
        retry_lineage=retry_lineage,
        partial_output_policy=partial_output_policy,
        trusted_diff=trusted_diff,
    )
    satisfied = [
        "queued job cancellation",
        "running cancel request recorded",
        "failed/canceled retry support",
        "state-file cancel flag persisted",
        "retry lineage manifest emitted",
        "cancellation/retry manifest hash emitted",
        "step status head hash emitted",
        "transition evidence emitted",
        "partial output policy emitted",
        "partial output review-required policy emitted",
        "partial output cleanup status emitted",
        "partial output cleanup limitation warning",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted cancellation/retry transition diff pass")
    if validation_plan.get("validation_plan_hash"):
        satisfied.append("cancellation/retry report-grade validation plan emitted")
        satisfied.append("cancellation/retry report-grade ready slots emitted")
    blockers = [
        "running-parser-cancel-is-cooperative-and-stage-boundary-limited",
        "partial-output-cleanup-and-resume-policy-still-needs-large-case-validation",
        *CANCELLATION_RETRY_REPORT_GRADE_BLOCKERS,
    ]
    if (
        (not trusted_diff or trusted_diff.get("status") != "pass")
        and CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80 not in blockers
    ):
        blockers.append(CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80)
    return {
        "component": "long-running-job-cancellation-retry",
        "status": "cooperative-cancel-and-failed-canceled-retry-enabled",
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "job_status": job.status,
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": job.retry_attempt,
        "retry_supported_for": ["failed", "cancelled", "interrupted"],
        "cancellation_retry_manifest": manifest,
        "retry_lineage_profile": retry_lineage,
        "partial_output_policy": partial_output_policy,
        "cancellation_retry_report_grade_validation_plan": validation_plan,
        "cancellation_retry_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "trusted_cancellation_retry_diff": dict(trusted_diff) if trusted_diff else missing_cancellation_retry_trusted_diff(),
        "core_accuracy_gates": [
            build_accuracy_gate(
                80,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"job_status:{job.status}",
                    f"cancellation_requested:{job.cancellation_requested}",
                    f"retry_attempt:{job.retry_attempt}",
                    f"manifest_hash:{manifest.get('manifest_hash', '')}",
                    f"partial_output_policy_hash:{manifest.get('partial_output_policy_hash', '')}",
                    f"step_status_head_hash:{manifest.get('step_status_head_hash', '')}",
                    f"retry_lineage_hash:{manifest.get('retry_lineage_hash', '')}",
                    f"partial_output_cleanup_status:{manifest.get('partial_output_cleanup_status', '')}",
                    f"cancellation_retry_report_grade_validation_plan_hash:{validation_plan.get('validation_plan_hash', '')}",
                    f"cancellation_retry_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}",
                    f"cancellation_retry_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}",
                    "retry_supported_for:failed,cancelled,interrupted",
                ],
            )
        ],
        "supports": [
            "queued-job-cancel",
            "running-job-cancel-request-record",
            "failed-or-canceled-run-retry",
            "retry-lineage-profile",
            "state-file-persisted-cancel-flag",
            "partial-output-policy-preserved-for-review",
        ],
        "blockers": blockers,
    }


def cancellation_retry_report_grade_validation_plan(
    job: RunJob,
    *,
    manifest: Mapping[str, object],
    retry_lineage: Mapping[str, object],
    partial_output_policy: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else missing_cancellation_retry_trusted_diff()
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "cancellation-retry-manifest",
            "status": "ready",
            "evidence_ref": "cancellation_retry_manifest.manifest_hash",
            "evidence_hash": str(manifest.get("manifest_hash") or ""),
            "description": "Cancellation/retry manifest binds status, cancel flag, retry eligibility, steps, and partial-output policy.",
        },
        {
            "slot_id": "retry-lineage-profile",
            "status": "ready",
            "evidence_ref": "retry_lineage_profile.lineage_hash",
            "evidence_hash": str(retry_lineage.get("lineage_hash") or ""),
            "description": "Retry lineage records the source run and retry attempt for failed/canceled jobs.",
        },
        {
            "slot_id": "partial-output-policy",
            "status": "ready",
            "evidence_ref": "partial_output_policy.policy_hash",
            "evidence_hash": str(partial_output_policy.get("policy_hash") or ""),
            "description": "Partial outputs are preserved for analyst review and are not silently deleted.",
        },
        {
            "slot_id": "transition-evidence",
            "status": "ready",
            "evidence_ref": "cancellation_retry_manifest.transition_head_hash",
            "evidence_hash": str(manifest.get("transition_head_hash") or ""),
            "description": "Transition evidence records cancel/retry state changes for replay review.",
        },
        {
            "slot_id": "step-status-head",
            "status": "ready",
            "evidence_ref": "cancellation_retry_manifest.step_status_head_hash",
            "evidence_hash": str(manifest.get("step_status_head_hash") or ""),
            "description": "Step statuses are hashed so partial progress can be cited without dumping all job details.",
        },
        {
            "slot_id": "trusted-diff-disclosure",
            "status": "ready",
            "evidence_ref": "trusted_cancellation_retry_diff.status",
            "evidence_hash": hashlib.sha256(str(trusted_diff.get("status", "missing")).encode("utf-8")).hexdigest(),
            "description": "The assessment explicitly records whether a trusted transition oracle was attached.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "trusted-cancellation-retry-transition-diff",
            "status": "blocked",
            "blocker": CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80
            if trusted_diff.get("status") != "pass"
            else "trusted-diff-present-but-commercial-retest-required",
            "required_evidence": "trusted transition manifest diff for queued, running, canceled, failed, and retried jobs",
        },
        {
            "slot_id": "parser-level-cooperative-cancellation-load",
            "status": "blocked",
            "blocker": "parser-level-cooperative-cancellation-load-validation-required",
            "required_evidence": "long-running parser workload proving cancel request, stage boundary, and partial-output review behavior",
        },
        {
            "slot_id": "partial-output-cleanup-resume",
            "status": "blocked",
            "blocker": "partial-output-cleanup-resume-validation-required",
            "required_evidence": "resume/cleanup replay showing no evidence loss and no duplicate output after retry",
        },
        {
            "slot_id": "idempotent-retry-output",
            "status": "blocked",
            "blocker": "idempotent-retry-output-validation-required",
            "required_evidence": "failed/canceled retry replay with output identity and duplicate-prevention assertions",
        },
        {
            "slot_id": "long-running-parser-state-checkpoint",
            "status": "blocked",
            "blocker": "long-running-parser-state-checkpoint-validation-required",
            "required_evidence": "checkpoint/resume telemetry for parser stages interrupted by cancellation",
        },
        {
            "slot_id": "multi-platform-cancel-retry",
            "status": "blocked",
            "blocker": "multi-platform-cancel-retry-validation-required",
            "required_evidence": "Windows, macOS, and Linux cancellation/retry run logs with matching manifests",
        },
    ]
    plan_core = {
        "profile_version": CANCELLATION_RETRY_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 80,
        "gap_id": LONG_RUNNING_JOB_GAP_ID,
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "run_id": job.run_id,
        "job_status": job.status,
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": int(job.retry_attempt or 0),
        "manifest_hash": str(manifest.get("manifest_hash") or ""),
        "retry_lineage_hash": str(retry_lineage.get("lineage_hash") or ""),
        "partial_output_policy_hash": str(partial_output_policy.get("policy_hash") or ""),
        "partial_output_cleanup_status": str(partial_output_policy.get("partial_output_cleanup_status") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(CANCELLATION_RETRY_REPORT_GRADE_BLOCKERS),
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as local cancellation/retry control evidence only; do not claim commercial-grade long-running parser cancellation until blocking slots are satisfied.",
    }
    validation_plan_hash = hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**plan_core, "validation_plan_hash": validation_plan_hash}


def missing_cancellation_retry_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "blocker": CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80,
        "required_trusted_tools": sorted(CANCELLATION_RETRY_TRUSTED_TOOLS),
    }


def build_cancellation_retry_trusted_diff(
    rapid_job: Mapping[str, object],
    trusted_job: Mapping[str, object],
    *,
    trusted_tool: str = "cancellation-retry-transition-manifest",
) -> dict[str, object]:
    rapid_manifest = cancellation_retry_manifest(rapid_job)
    trusted_manifest = cancellation_retry_manifest(trusted_job)
    compared_fields = [
        "status",
        "cancellation_requested",
        "retry_supported_for",
        "retry_of_run_id",
        "retry_attempt",
        "step_statuses",
        "step_status_head_hash",
        "transition_head_hash",
        "retry_lineage_hash",
        "partial_output_policy_hash",
        "partial_output_cleanup_status",
        "cleanup_validation_required",
        "safe_to_auto_delete_partial_outputs",
        "manifest_hash",
    ]
    mismatches = [
        {"field": field, "rapid": rapid_manifest.get(field), "trusted": trusted_manifest.get(field)}
        for field in compared_fields
        if rapid_manifest.get(field) != trusted_manifest.get(field)
    ]
    status = "pass" if not mismatches and trusted_tool in CANCELLATION_RETRY_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "compared_fields": compared_fields,
        "mismatches": mismatches,
        "blocker": None if status == "pass" else CANCELLATION_RETRY_TRUSTED_DIFF_BLOCKER_80,
    }


def cancellation_retry_manifest(job: Mapping[str, object]) -> dict[str, object]:
    assessment = job.get("cancellation_retry_assessment")
    retry_supported = []
    if isinstance(assessment, Mapping):
        retry_value = assessment.get("retry_supported_for")
        if isinstance(retry_value, list):
            retry_supported = sorted(str(value) for value in retry_value)
    if not retry_supported:
        retry_value = job.get("retry_supported_for")
        if isinstance(retry_value, list):
            retry_supported = sorted(str(value) for value in retry_value)
    if not retry_supported:
        retry_supported = ["cancelled", "failed", "interrupted"]
    steps = job.get("steps")
    step_statuses: list[str] = []
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, Mapping):
                continue
            step_statuses.append(f"{step.get('name')}:{step.get('status')}")
    transition_profile = job.get("transition_log_profile")
    transition_hash = ""
    transition_count = 0
    if isinstance(transition_profile, Mapping):
        transition_hash = str(transition_profile.get("head_hash") or "")
        transition_count = int(transition_profile.get("transition_count") or 0)
    partial_output_policy = job.get("partial_output_policy")
    partial_output_policy_hash = ""
    partial_output_cleanup_status = ""
    cleanup_validation_required = True
    safe_to_auto_delete_partial_outputs = False
    if isinstance(partial_output_policy, Mapping):
        partial_output_policy_hash = str(partial_output_policy.get("policy_hash") or "")
        partial_output_cleanup_status = str(partial_output_policy.get("partial_output_cleanup_status") or "")
        cleanup_validation_required = bool(partial_output_policy.get("cleanup_validation_required", True))
        safe_to_auto_delete_partial_outputs = bool(
            partial_output_policy.get("safe_to_auto_delete_partial_outputs", False)
        )
    retry_lineage = job.get("retry_lineage_profile")
    retry_lineage_hash = ""
    if isinstance(retry_lineage, Mapping):
        retry_lineage_hash = str(retry_lineage.get("lineage_hash") or "")
    step_status_head_hash = hashlib.sha256(json.dumps(step_statuses, sort_keys=True).encode("utf-8")).hexdigest()
    manifest_core = {
        "profile": "cancellation-retry-manifest-v1",
        "profile_version": "cancellation-retry-manifest-v1",
        "item_number": 80,
        "status": job.get("status"),
        "cancellation_requested": bool(job.get("cancellation_requested")),
        "retry_of_run_id": str(job["retry_of_run_id"]) if job.get("retry_of_run_id") else None,
        "retry_attempt": int(job.get("retry_attempt") or 0),
        "retry_supported_for": retry_supported,
        "step_statuses": step_statuses,
        "step_status_head_hash": step_status_head_hash,
        "transition_count": transition_count,
        "transition_head_hash": transition_hash,
        "retry_lineage_hash": retry_lineage_hash,
        "partial_output_policy_hash": partial_output_policy_hash,
        "partial_output_cleanup_strategy": (
            str(partial_output_policy.get("cleanup_strategy") or "")
            if isinstance(partial_output_policy, Mapping)
            else ""
        ),
        "partial_output_cleanup_status": partial_output_cleanup_status,
        "partial_output_review_required": (
            bool(partial_output_policy.get("review_required_before_cleanup", True))
            if isinstance(partial_output_policy, Mapping)
            else True
        ),
        "cleanup_validation_required": cleanup_validation_required,
        "safe_to_auto_delete_partial_outputs": safe_to_auto_delete_partial_outputs,
        "transition_evidence": {
            "transition_count": transition_count,
            "transition_head_hash": transition_hash,
            "step_status_head_hash": step_status_head_hash,
        },
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "commercial_claim_allowed": False,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def cancellation_retry_manifest_source(job: RunJob) -> dict[str, object]:
    return {
        "status": job.status,
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": job.retry_attempt,
        "retry_supported_for": ["failed", "cancelled", "interrupted"],
        "steps": job.steps,
        "transition_log_profile": job_transition_log_profile(job.transition_log),
        "retry_lineage_profile": job_retry_lineage_profile(job),
        "partial_output_policy": job_partial_output_policy(job),
    }
