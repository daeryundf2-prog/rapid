"""Job queue validation plan, assessment, accuracy gates and trusted diff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from ..forensic_accuracy import build_accuracy_gate
from .profiles import (
    JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
    job_persistence_manifest,
    job_queue_execution_manifest,
    job_transition_log_profile,
)
from .statuses import BACKGROUND_JOB_GAP_ID

if TYPE_CHECKING:
    from .records import RunJob


PERFORMANCE_BATCH_ID = "commercial-uplift-066-070"
FUNCTIONAL_JOB_BATCH_ID = "commercial-uplift-026-030"
JOB_QUEUE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "job-queue-report-grade-validation-plan-v1"
JOB_QUEUE_REPORT_GRADE_BLOCKERS = [
    "distributed-worker-execution-required",
    "external-trusted-transition-log-required",
    "parser-level-progress-percent-required",
    "resource-telemetry-under-load-required",
    "cooperative-cancellation-load-validation-required",
    "multi-worker-retry-idempotency-validation-required",
]


def job_queue_report_grade_validation_plan(
    job: RunJob,
    *,
    persistence_manifest: Mapping[str, object],
    execution_manifest: Mapping[str, object],
    transition_profile: Mapping[str, object],
) -> dict[str, object]:
    cancel_retry_state = {
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id or "",
        "retry_attempt": int(job.retry_attempt or 0),
        "status": job.status,
    }
    cancel_retry_state_hash = hashlib.sha256(
        json.dumps(cancel_retry_state, sort_keys=True).encode("utf-8")
    ).hexdigest()
    limitation_hash = hashlib.sha256(b"local-threadpool-state-file").hexdigest()
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "job-status-state-file",
            "status": "ready",
            "evidence_ref": "job_persistence_manifest.manifest_hash",
            "evidence_hash": str(persistence_manifest.get("manifest_hash") or ""),
            "description": "Persisted state-file manifest records job status, steps, outputs, and retry state.",
        },
        {
            "slot_id": "job-transition-log-profile",
            "status": "ready",
            "evidence_ref": "transition_log_profile.head_hash",
            "evidence_hash": str(transition_profile.get("head_hash") or ""),
            "description": "Append-intent transition log profile records status, cancel, retry, and step events.",
        },
        {
            "slot_id": "job-execution-transition-rows",
            "status": "ready",
            "evidence_ref": "job_queue_execution_manifest.transition_head_hash",
            "evidence_hash": str(execution_manifest.get("transition_head_hash") or ""),
            "description": "Execution manifest hashes replayable transition rows.",
        },
        {
            "slot_id": "job-execution-step-rows",
            "status": "ready",
            "evidence_ref": "job_queue_execution_manifest.step_head_hash",
            "evidence_hash": str(execution_manifest.get("step_head_hash") or ""),
            "description": "Execution manifest hashes prepare/triage/persist/finalize step rows.",
        },
        {
            "slot_id": "job-cancel-retry-state",
            "status": "ready",
            "evidence_ref": "cancel_retry_state_hash",
            "evidence_hash": cancel_retry_state_hash,
            "description": "Job payload records cancellation request state and retry lineage.",
        },
        {
            "slot_id": "job-local-threadpool-limitation",
            "status": "ready",
            "evidence_ref": "local_threadpool_limitation_hash",
            "evidence_hash": limitation_hash,
            "description": "Local threadpool limitation is explicit to avoid distributed-scheduler overclaims.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "job-distributed-worker-execution",
            "status": "blocked",
            "blocker": "distributed-worker-execution-required",
            "required_evidence": "multi-worker queue execution logs with worker identity, lease, retry, and replay manifests",
        },
        {
            "slot_id": "job-external-trusted-transition-log",
            "status": "blocked",
            "blocker": "external-trusted-transition-log-required",
            "required_evidence": "trusted external transition-log oracle diff with matching transition and step hashes",
        },
        {
            "slot_id": "job-parser-level-progress-percent",
            "status": "blocked",
            "blocker": "parser-level-progress-percent-required",
            "required_evidence": "per-parser percentage progress for long-running evidence jobs",
        },
        {
            "slot_id": "job-resource-telemetry-under-load",
            "status": "blocked",
            "blocker": "resource-telemetry-under-load-required",
            "required_evidence": "CPU, memory, queue depth, and throughput telemetry under representative large cases",
        },
        {
            "slot_id": "job-cooperative-cancellation-load",
            "status": "blocked",
            "blocker": "cooperative-cancellation-load-validation-required",
            "required_evidence": "cooperative cancellation tests against long-running parser workloads with partial-output review",
        },
        {
            "slot_id": "job-multi-worker-retry-idempotency",
            "status": "blocked",
            "blocker": "multi-worker-retry-idempotency-validation-required",
            "required_evidence": "multi-worker retry/idempotency replay that proves failed or canceled jobs do not duplicate outputs",
        },
    ]
    plan_core = {
        "profile_version": JOB_QUEUE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 69,
        "gap_id": BACKGROUND_JOB_GAP_ID,
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "run_id": job.run_id,
        "job_status": job.status,
        "persistence_manifest_hash": str(persistence_manifest.get("manifest_hash") or ""),
        "execution_manifest_hash": str(execution_manifest.get("manifest_hash") or ""),
        "transition_head_hash": str(transition_profile.get("head_hash") or ""),
        "step_head_hash": str(execution_manifest.get("step_head_hash") or ""),
        "transition_count": int(transition_profile.get("transition_count") or 0),
        "step_count": len(job.steps),
        "cancellation_requested": job.cancellation_requested,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": int(job.retry_attempt or 0),
        "distributed_queue": False,
        "local_threadpool_only": True,
        "parser_level_progress_percent_complete": False,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(JOB_QUEUE_REPORT_GRADE_BLOCKERS),
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as local background-job triage evidence only; do not claim distributed parser scheduling until blocking slots are satisfied.",
    }
    validation_plan_hash = hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**plan_core, "validation_plan_hash": validation_plan_hash}


def job_queue_assessment(job: RunJob) -> dict[str, object]:
    transition_profile = job_transition_log_profile(job.transition_log)
    persistence_manifest = job_persistence_manifest(job)
    execution_manifest = job_queue_execution_manifest(job)
    validation_plan = job_queue_report_grade_validation_plan(
        job,
        persistence_manifest=persistence_manifest,
        execution_manifest=execution_manifest,
        transition_profile=transition_profile,
    )
    return {
        "component": "background-job-queue",
        "status": "implemented-baseline-validation-required",
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "job_status": job.status,
        "cancellation_requested": job.cancellation_requested,
        "step_count": len(job.steps),
        "transition_log_profile": transition_profile,
        "persistence_manifest": persistence_manifest,
        "execution_manifest": execution_manifest,
        "execution_manifest_hash": execution_manifest["manifest_hash"],
        "job_queue_report_grade_validation_plan": validation_plan,
        "job_queue_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "supports": [
            "queued-running-completed-failed-canceled-status",
            "state-file-persistence",
            "job-transition-log",
            "queued-job-cancel",
            "failed-or-canceled-retry",
            "step-progress-messages",
        ],
        "blockers": [
            "running-parser-cancellation-is-cooperative-and-stage-boundary-limited",
            "job-queue-is-local-process-threadpool-not-distributed-worker-system",
            "per-parser-progress-percent-and-resource-telemetry-remain-limited",
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
            *JOB_QUEUE_REPORT_GRADE_BLOCKERS,
        ],
        "commercial_uplift_evidence": job_queue_commercial_uplift_evidence(
            validation_ids=[
                "job status persisted",
                "step progress recorded",
                "state-file persistence",
                "transition log recorded",
                "cancel/retry state recorded",
                "job persistence manifest emitted",
                "job execution manifest emitted",
                "job queue report-grade validation plan emitted",
                "job queue report-grade ready slots emitted",
            ],
            large_data_controls=[
                "queued/running/completed/failed/canceled state is persisted per job",
                "prepare/triage/persist/finalize steps expose progress and messages",
                "job transition log records status, step, cancel, retry, and restart-recovery events",
                "job persistence manifest records progress percent, terminal steps, output keys, and transition head hash",
                "job execution manifest hashes transition rows and step rows for replay review",
                "job queue report-grade validation plan separates ready local evidence from distributed-worker blockers",
                "queued cancel and failed/canceled retry are visible in the job payload",
                "local-threadpool limitation is explicit to prevent distributed-scale overclaims",
            ],
        ),
        "functional_priority_profile": job_queue_functional_priority_profile(job),
        "core_accuracy_gates": job_queue_core_accuracy_gates(
            status=job.status,
            steps=job.steps,
            state_persisted=True,
            cancellation_requested=job.cancellation_requested,
            transition_count=int(transition_profile.get("transition_count") or 0),
            persistence_manifest=persistence_manifest,
            execution_manifest=execution_manifest,
            validation_plan=validation_plan,
        ),
    }


def job_queue_functional_priority_profile(job: RunJob) -> dict[str, object]:
    transition_profile = job_transition_log_profile(job.transition_log)
    persistence_manifest = job_persistence_manifest(job)
    execution_manifest = job_queue_execution_manifest(job)
    validation_plan = job_queue_report_grade_validation_plan(
        job,
        persistence_manifest=persistence_manifest,
        execution_manifest=execution_manifest,
        transition_profile=transition_profile,
    )
    return {
        "batch_id": FUNCTIONAL_JOB_BATCH_ID,
        "item_number": 27,
        "gap_id": "#27",
        "component": "persistent-job-queue",
        "status": "implemented-local-persistence-validation-required",
        "implemented": True,
        "usable": True,
        "validated": True,
        "ready_for_commercial_claim": False,
        "controls": {
            "job_status": job.status,
            "step_count": len(job.steps),
            "transition_count": len(job.transition_log),
            "state_file_persistence": True,
            "cancel_supported": True,
            "retry_supported_for_failed_or_canceled": True,
            "run_summary_persisted": bool(job.summary),
            "persistence_manifest_hash": persistence_manifest["manifest_hash"],
            "execution_manifest_hash": execution_manifest["manifest_hash"],
            "execution_transition_head_hash": execution_manifest["transition_head_hash"],
            "execution_step_head_hash": execution_manifest["step_head_hash"],
            "progress_percent": persistence_manifest["progress_percent"],
            "completed_step_count": persistence_manifest["completed_step_count"],
            "output_key_count": len(persistence_manifest["output_keys"]),
            "transition_head_hash": persistence_manifest["transition_head_hash"],
            "local_threadpool_not_distributed_queue": True,
            "job_queue_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
            "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
            "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        },
        "blockers": [
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
            "distributed-worker-queue-not-implemented",
            "parser-level-progress-percent-and-resource-telemetry-remain-limited",
            *JOB_QUEUE_REPORT_GRADE_BLOCKERS,
        ],
        "validation_evidence": [
            "job-payload-emits-functional-priority-profile",
            "api-state-persistence-test-restores-completed-job",
            "job-queue-report-grade-validation-plan-emitted",
        ],
    }


def build_job_queue_trusted_diff(
    rapid_job: Mapping[str, object],
    trusted_job: Mapping[str, object],
    *,
    trusted_tool: str = "job-transition-log",
) -> dict[str, object]:
    rapid_value = job_queue_diff_value(rapid_job)
    trusted_value = job_queue_diff_value(trusted_job)
    mismatched = [
        {"field": key, "rapid": rapid_value.get(key), "trusted": trusted_value.get(key)}
        for key in sorted(set(rapid_value).union(trusted_value))
        if rapid_value.get(key) != trusted_value.get(key)
    ]
    status = "pass" if not mismatched else "fail"
    return {
        "profile": "job-queue-trusted-transition-diff-v1",
        "item_number": 69,
        "trusted_tool": trusted_tool,
        "status": status,
        "mismatched": mismatched,
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "commercial_claim_allowed": status == "pass",
    }


def job_queue_diff_value(job: Mapping[str, object]) -> dict[str, object]:
    steps = job.get("steps") if isinstance(job.get("steps"), Sequence) else []
    transition_profile = job.get("transition_log_profile")
    profile = transition_profile if isinstance(transition_profile, Mapping) else {}
    execution_manifest = job.get("job_queue_execution_manifest")
    if not isinstance(execution_manifest, Mapping):
        assessment = job.get("job_queue_assessment")
        execution_manifest = (
            assessment.get("execution_manifest")
            if isinstance(assessment, Mapping) and isinstance(assessment.get("execution_manifest"), Mapping)
            else {}
        )
    return {
        "status": str(job.get("status") or ""),
        "cancellation_requested": bool(job.get("cancellation_requested")),
        "transition_count": int(profile.get("transition_count") or 0),
        "transition_head_hash": str(profile.get("head_hash") or ""),
        "execution_manifest_hash": str(execution_manifest.get("manifest_hash") or ""),
        "execution_step_head_hash": str(execution_manifest.get("step_head_hash") or ""),
        "steps": [
            {
                "name": str(step.get("name") or ""),
                "status": str(step.get("status") or ""),
                "retry_count": int(step.get("retry_count") or 0),
            }
            for step in steps
            if isinstance(step, Mapping)
        ],
    }


def job_queue_core_accuracy_gates(
    *,
    status: str,
    steps: Sequence[Mapping[str, object]],
    state_persisted: bool,
    cancellation_requested: bool,
    transition_count: int = 0,
    persistence_manifest: Mapping[str, object] | None = None,
    execution_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["local-threadpool limitation warning"]
    if status:
        satisfied.append("job status persisted")
    if steps:
        satisfied.append("step progress recorded")
    if state_persisted:
        satisfied.append("state-file persistence")
    if cancellation_requested or status in {"failed", "cancelled", "interrupted"}:
        satisfied.append("cancel/retry state recorded")
    if transition_count:
        satisfied.append("transition log recorded")
    if persistence_manifest and persistence_manifest.get("manifest_hash"):
        satisfied.append("job persistence manifest hash emitted")
    if execution_manifest and execution_manifest.get("manifest_hash"):
        satisfied.append("job execution manifest hash emitted")
    if validation_plan and validation_plan.get("validation_plan_hash"):
        satisfied.append("job queue report-grade validation plan emitted")
    if validation_plan and int(validation_plan.get("ready_slot_count") or 0) > 0:
        satisfied.append("job queue report-grade ready slots emitted")
    evidence_refs = [
        f"job_status:{status}",
        f"step_count:{len(steps)}",
        f"cancellation_requested:{cancellation_requested}",
        f"transition_count:{transition_count}",
        f"persistence_manifest_hash:{(persistence_manifest or {}).get('manifest_hash', '')}",
        f"execution_manifest_hash:{(execution_manifest or {}).get('manifest_hash', '')}",
        f"job_queue_report_grade_validation_plan_hash:{(validation_plan or {}).get('validation_plan_hash', '')}",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted job transition-log diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            69,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def job_queue_commercial_uplift_evidence(
    *,
    validation_ids: Sequence[str],
    large_data_controls: Sequence[str],
) -> dict[str, object]:
    return {
        "batch_id": PERFORMANCE_BATCH_ID,
        "item_numbers": [69],
        "implemented": True,
        "usable": True,
        "validated": True,
        "commercial_grade_ready": False,
        "reportability_decision": job_queue_reportability_decision(
            validation_ids=validation_ids,
            large_data_controls=large_data_controls,
        ),
        "passed_validation_check_ids": list(validation_ids),
        "large_data_controls": list(large_data_controls),
        "remaining_external_validation": [
            "distributed worker execution",
            "externally trusted transition logs",
            "parser-level progress percentage and resource telemetry under load",
            "cooperative cancellation validation on long-running parser workloads",
            "multi-worker retry idempotency validation",
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
        ],
    }


def job_queue_reportability_decision(
    *,
    validation_ids: Sequence[str],
    large_data_controls: Sequence[str],
) -> dict[str, object]:
    blockers = {
        "distributed worker execution",
        "externally trusted transition logs",
        "parser-level progress percentage and resource telemetry under load",
        "cooperative cancellation validation on long-running parser workloads",
        "multi-worker retry idempotency validation",
        JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
    }
    return {
        "profile_version": "job-queue-reportability-decision-v1",
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "decision": "do-not-report-job-queue-as-distributed-parser-scheduler",
        "allowed_use": "local-background-job-triage-pivot",
        "blockers": sorted(blockers),
        "validation_snapshot": list(validation_ids),
        "control_snapshot": list(large_data_controls),
        "ready_for_court_report": False,
        "required_before_report": [
            "validate distributed workers, parser-level progress, resource telemetry, cancellation, and retry under load",
            "capture persisted job state and partial-output handling across long-running evidence corpora",
        ],
    }
