"""Job steps and the job transition log."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping
from typing import TYPE_CHECKING

from .queue_evidence import (
    job_queue_commercial_uplift_evidence,
    job_queue_core_accuracy_gates,
)
from .statuses import BACKGROUND_JOB_GAP_ID, LONG_RUNNING_JOB_GAP_ID

if TYPE_CHECKING:
    from .records import RunJob


JOB_STEP_NAMES = ("prepare", "triage", "persist", "finalize")


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def default_job_steps() -> list[dict[str, object]]:
    return [
        {
            "name": name,
            "status": "pending",
            "retry_count": 0,
            "started_at": None,
            "completed_at": None,
            "message": "",
            "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
            "operational_gap_ids": [BACKGROUND_JOB_GAP_ID, LONG_RUNNING_JOB_GAP_ID],
            "core_accuracy_gates": job_queue_core_accuracy_gates(
                status="pending",
                steps=[],
                state_persisted=False,
                cancellation_requested=False,
            ),
            "commercial_uplift_evidence": job_queue_commercial_uplift_evidence(
                validation_ids=["job status persisted"],
                large_data_controls=[
                    "pending step is initialized before execution",
                    "step metadata survives state-file persistence",
                ],
            ),
        }
        for name in JOB_STEP_NAMES
    ]


def update_step(steps: list[dict[str, object]], name: str, status: str, *, message: str = "") -> list[dict[str, object]]:
    output = [dict(step) for step in (steps or default_job_steps())]
    existing_names = {str(step.get("name")) for step in output}
    for missing in JOB_STEP_NAMES:
        if missing not in existing_names:
            output.append(
                {
                    "name": missing,
                    "status": "pending",
                    "retry_count": 0,
                    "started_at": None,
                    "completed_at": None,
                    "message": "",
                    "commercial_gap_ids": [BACKGROUND_JOB_GAP_ID],
                    "operational_gap_ids": [BACKGROUND_JOB_GAP_ID, LONG_RUNNING_JOB_GAP_ID],
                    "core_accuracy_gates": job_queue_core_accuracy_gates(
                        status="pending",
                        steps=output,
                        state_persisted=False,
                        cancellation_requested=False,
                    ),
                    "commercial_uplift_evidence": job_queue_commercial_uplift_evidence(
                        validation_ids=["job status persisted"],
                        large_data_controls=[
                            f"missing step `{missing}` is restored with queue metadata",
                            "restored step remains visible for retry/cancel auditing",
                        ],
                    ),
                }
            )
    timestamp = now_iso()
    for step in output:
        if step.get("name") != name:
            continue
        previous_status = str(step.get("status") or "pending")
        if status == "running" and previous_status == "failed":
            step["retry_count"] = int(step.get("retry_count") or 0) + 1
        step["status"] = status
        step["message"] = message
        step["commercial_gap_ids"] = [BACKGROUND_JOB_GAP_ID]
        step["operational_gap_ids"] = [BACKGROUND_JOB_GAP_ID, LONG_RUNNING_JOB_GAP_ID]
        step["core_accuracy_gates"] = job_queue_core_accuracy_gates(
            status=status,
            steps=output,
            state_persisted=False,
            cancellation_requested=False,
        )
        step["commercial_uplift_evidence"] = job_queue_commercial_uplift_evidence(
            validation_ids=["job status persisted", "step progress recorded"],
            large_data_controls=[
                f"step `{name}` status transitioned to `{status}`",
                "started/completed timestamps and retry count are maintained per step",
            ],
        )
        if status == "running" and not step.get("started_at"):
            step["started_at"] = timestamp
        if status in {"completed", "failed", "skipped", "cancelled"}:
            step["completed_at"] = timestamp
        break
    return output


def append_job_transition(
    job: RunJob,
    *,
    event_type: str,
    status: str,
    step: str | None = None,
    step_status: str | None = None,
    message: str = "",
    details: Mapping[str, object] | None = None,
) -> None:
    job.transition_log.append(
        build_job_transition_record(
            job,
            event_type=event_type,
            status=status,
            step=step,
            step_status=step_status,
            message=message,
            details=details,
        )
    )


def build_job_transition_record(
    job: RunJob,
    *,
    event_type: str,
    status: str,
    step: str | None = None,
    step_status: str | None = None,
    message: str = "",
    details: Mapping[str, object] | None = None,
) -> dict[str, object]:
    return {
        "sequence": len(job.transition_log) + 1,
        "event_type": event_type,
        "status": status,
        "step": step,
        "step_status": step_status,
        "message": message,
        "details": dict(details or {}),
        "recorded_at": now_iso(),
    }
