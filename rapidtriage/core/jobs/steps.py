"""Job steps and the job transition log."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from ..evidence_text import json_sha256

if TYPE_CHECKING:
    from .records import RunJob


JOB_STEP_NAMES = ("prepare", "triage", "persist", "finalize")


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _pending_step(name: str) -> dict[str, object]:
    return {
        "name": name,
        "status": "pending",
        "retry_count": 0,
        "started_at": None,
        "completed_at": None,
        "message": "",
    }


def default_job_steps() -> list[dict[str, object]]:
    return [_pending_step(name) for name in JOB_STEP_NAMES]


def update_step(steps: list[dict[str, object]], name: str, status: str, *, message: str = "") -> list[dict[str, object]]:
    output = [dict(step) for step in (steps or default_job_steps())]
    existing_names = {str(step.get("name")) for step in output}
    output.extend(_pending_step(missing) for missing in JOB_STEP_NAMES if missing not in existing_names)
    timestamp = now_iso()
    for step in output:
        if step.get("name") != name:
            continue
        previous_status = str(step.get("status") or "pending")
        if status == "running" and previous_status == "failed":
            step["retry_count"] = int(step.get("retry_count") or 0) + 1
        step["status"] = status
        step["message"] = message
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


def job_transition_log_profile(transition_log: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """Counts of the recorded transitions and a digest that changes with every new one."""
    return {
        "transition_count": len(transition_log),
        "head_hash": json_sha256([{key: value for key, value in item.items() if key != "recorded_at"} for item in transition_log]),
        "event_type_counts": dict(sorted(Counter(str(item.get("event_type") or "") for item in transition_log).items())),
    }
