"""Hashed profiles of a job's transitions, retries, partial outputs and persistence."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from .statuses import BACKGROUND_JOB_GAP_ID, LONG_RUNNING_JOB_GAP_ID

if TYPE_CHECKING:
    from .records import RunJob


JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69 = "trusted-job-transition-log-diff-missing"


def job_transition_log_profile(transition_log: Sequence[Mapping[str, object]]) -> dict[str, object]:
    normalized = [
        {
            "sequence": int(item.get("sequence") or index + 1),
            "event_type": str(item.get("event_type") or ""),
            "status": str(item.get("status") or ""),
            "step": str(item.get("step") or ""),
            "step_status": str(item.get("step_status") or ""),
            "message": str(item.get("message") or ""),
            "details": dict(item.get("details") or {}) if isinstance(item.get("details"), Mapping) else {},
        }
        for index, item in enumerate(transition_log)
        if isinstance(item, Mapping)
    ]
    digest = hashlib.sha256(json.dumps(normalized, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    event_counts = Counter(item["event_type"] for item in normalized)
    return {
        "profile_version": "job-transition-log-profile-v1",
        "transition_count": len(normalized),
        "head_hash": digest,
        "event_type_counts": dict(sorted(event_counts.items())),
        "append_only_intent": True,
        "database_enforced_append_only": False,
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "commercial_claim_allowed": False,
    }


def job_retry_lineage_profile(job: RunJob) -> dict[str, object]:
    lineage_core = {
        "profile_version": "job-retry-lineage-profile-v1",
        "run_id": job.run_id,
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": max(0, int(job.retry_attempt or 0)),
        "is_retry": bool(job.retry_of_run_id),
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "commercial_claim_allowed": False,
    }
    lineage_hash = hashlib.sha256(json.dumps(lineage_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**lineage_core, "lineage_hash": lineage_hash}


def job_partial_output_policy(job: RunJob) -> dict[str, object]:
    outputs = job.summary.get("outputs") if isinstance(job.summary, Mapping) else None
    output_paths = sorted(str(path) for path in outputs.values()) if isinstance(outputs, Mapping) else []
    output_head_hash = hashlib.sha256(json.dumps(output_paths, sort_keys=True).encode("utf-8")).hexdigest()
    policy_core = {
        "profile_version": "job-partial-output-policy-v1",
        "job_status": job.status,
        "output_dir": job.request.output_dir or "",
        "known_output_count": len(output_paths),
        "known_outputs": output_paths[:20],
        "known_output_head_hash": output_head_hash,
        "outputs_truncated": len(output_paths) > 20,
        "partial_outputs_possible": (
            job.status in {"failed", "cancelled", "interrupted", "running"}
            or job.plan_outcome in {"partial", "cancelled", "failed", "interrupted"}
        ),
        "cleanup_strategy": "preserve-for-analyst-review",
        "partial_output_cleanup_status": "preserved-not-cleaned",
        "safe_to_auto_delete_partial_outputs": False,
        "review_required_before_cleanup": True,
        "cleanup_validation_required": True,
        "resume_strategy": "rerun-or-explicit-resume-flag-required",
        "large_case_validation_required": True,
        "commercial_gap_ids": [LONG_RUNNING_JOB_GAP_ID],
        "commercial_claim_allowed": False,
    }
    policy_hash = hashlib.sha256(json.dumps(policy_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**policy_core, "policy_hash": policy_hash}


def job_persistence_manifest(job: RunJob) -> dict[str, object]:
    transition_profile = job_transition_log_profile(job.transition_log)
    step_rows = [job_step_persistence_row(step, index=index) for index, step in enumerate(job.steps)]
    completed_steps = sum(1 for step in step_rows if step["terminal"])
    progress_percent = round((completed_steps / len(step_rows)) * 100, 2) if step_rows else 0.0
    summary_outputs = job.summary.get("outputs") if isinstance(job.summary, Mapping) and isinstance(job.summary.get("outputs"), Mapping) else {}
    manifest_core = {
        "profile_version": "job-persistence-manifest-v1",
        "item_number": 27,
        "gap_id": "#27",
        "run_id": job.run_id,
        "status": job.status,
        "state_file_persisted": True,
        "progress_percent": progress_percent,
        "step_count": len(step_rows),
        "completed_step_count": completed_steps,
        "step_rows": step_rows,
        "cancellation_requested": job.cancellation_requested,
        "cancel_supported": True,
        "retry_eligible": job.status in {"failed", "cancelled", "interrupted"},
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": job.retry_attempt,
        "transition_count": transition_profile.get("transition_count", 0),
        "transition_head_hash": transition_profile.get("head_hash", ""),
        "summary_persisted": bool(job.summary),
        "output_keys": sorted(str(key) for key in summary_outputs),
        "local_queue_model": "threadpool-state-file",
        "distributed_queue": False,
        "commercial_gap_ids": ["#27", BACKGROUND_JOB_GAP_ID],
        "commercial_claim_allowed": False,
        "blockers": [
            "distributed-worker-queue-not-implemented",
            "parser-level-progress-percent-and-resource-telemetry-remain-limited",
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
        ],
    }
    manifest_hash = hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def job_queue_execution_manifest(job: RunJob) -> dict[str, object]:
    transition_rows: list[dict[str, object]] = []
    for transition in job.transition_log:
        if not isinstance(transition, Mapping):
            continue
        row_core = {
            "sequence": int(transition.get("sequence") or len(transition_rows) + 1),
            "event_type": str(transition.get("event_type") or ""),
            "status": str(transition.get("status") or ""),
            "step": str(transition.get("step") or ""),
            "step_status": str(transition.get("step_status") or ""),
        }
        transition_rows.append(
            {
                **row_core,
                "row_hash": hashlib.sha256(json.dumps(row_core, sort_keys=True).encode("utf-8")).hexdigest(),
            }
        )
    step_rows: list[dict[str, object]] = []
    for index, step in enumerate(job.steps):
        row_core = job_step_persistence_row(step, index=index)
        step_rows.append(
            {
                **row_core,
                "row_hash": hashlib.sha256(json.dumps(row_core, sort_keys=True).encode("utf-8")).hexdigest(),
            }
        )
    transition_head_hash = hashlib.sha256(
        "\n".join(str(row["row_hash"]) for row in transition_rows).encode("ascii")
    ).hexdigest()
    step_head_hash = hashlib.sha256(
        "\n".join(str(row["row_hash"]) for row in step_rows).encode("ascii")
    ).hexdigest()
    manifest_core = {
        "profile_version": "job-queue-execution-manifest-v1",
        "item_number": 69,
        "gap_id": BACKGROUND_JOB_GAP_ID,
        "run_id": job.run_id,
        "status": job.status,
        "origin": job.origin,
        "state_model": "local-threadpool-state-file",
        "distributed_queue": False,
        "transition_row_count": len(transition_rows),
        "transition_head_hash": transition_head_hash,
        "step_row_count": len(step_rows),
        "step_head_hash": step_head_hash,
        "cancellation_requested": job.cancellation_requested,
        "cancel_supported": True,
        "retry_supported_for": ["cancelled", "failed", "interrupted"],
        "retry_of_run_id": job.retry_of_run_id,
        "retry_attempt": job.retry_attempt,
        "summary_persisted": bool(job.summary),
        "transition_rows": transition_rows[:200],
        "step_rows": step_rows,
        "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
        "commercial_claim_allowed": False,
        "blockers": [
            "distributed-worker-queue-not-implemented",
            "parser-level-progress-percent-and-resource-telemetry-remain-limited",
            "cooperative-cancellation-validation-under-load-not-attached",
            JOB_QUEUE_TRUSTED_DIFF_BLOCKER_69,
        ],
    }
    manifest_hash = hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def job_step_persistence_row(step: Mapping[str, object], *, index: int) -> dict[str, object]:
    status = str(step.get("status") or "pending")
    terminal = status in {"completed", "failed", "skipped", "cancelled", "interrupted"}
    return {
        "index": index,
        "name": str(step.get("name") or ""),
        "status": status,
        "terminal": terminal,
        "retry_count": int(step.get("retry_count") or 0),
        "started_at": str(step.get("started_at") or ""),
        "completed_at": str(step.get("completed_at") or ""),
        "message": str(step.get("message") or ""),
        "progress_state": "complete" if terminal else ("active" if status == "running" else "pending"),
    }
