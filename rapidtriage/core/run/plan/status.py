"""Task lookup and the statuses and counts derived from tasks."""

from __future__ import annotations

import copy
from collections.abc import Iterator, Mapping, Sequence

from ...failures import READ_IN_PART, Failure, partial_result_failure
from ...task_labels import TASK_LABELS
from .catalog import (
    REASON_INTERRUPTED,
    REASON_OPTION_OFF,
    REASON_PRE_RUN,
    REASON_SOURCE_NOT_READ,
    REASON_UNREAD_PARTITION,
    TASK_STATUSES,
    TERMINAL_TASK_STATUSES,
    UNFINISHED_TASK_STATUSES,
)
from .clock import parse_utc, utc_now

# --- derivation ----------------------------------------------------------------


def iter_tasks(plan: Mapping[str, object]) -> Iterator[dict[str, object]]:
    for group in plan.get("groups") or []:
        if isinstance(group, dict):
            for task in group.get("tasks") or []:
                if isinstance(task, dict):
                    yield task


def find_task(plan: Mapping[str, object], task_id: str) -> dict[str, object] | None:
    for task in iter_tasks(plan):
        if task.get("id") == task_id:
            return task
    return None


def find_group(plan: Mapping[str, object], group_id: str) -> dict[str, object] | None:
    for group in plan.get("groups") or []:
        if isinstance(group, dict) and group.get("id") == group_id:
            return group
    return None


def empty_counts() -> dict[str, int]:
    return {"total": 0, **{status: 0 for status in TASK_STATUSES}}


def derive_group_status(statuses: Sequence[str]) -> str:
    """Group status from its task statuses (plan P2 §3.1 precedence)."""
    if not statuses:
        return "completed"
    if any(status == "running" for status in statuses):
        return "running"
    if all(status == "queued" for status in statuses):
        return "queued"
    if all(status == "completed" for status in statuses):
        return "completed"
    if all(status == "skipped" for status in statuses):
        return "skipped"
    completed = sum(1 for status in statuses if status == "completed")
    if any(status == "queued" for status in statuses) and not any(
        status in {"partial", "failed", "cancelled"} for status in statuses
    ):
        # Some tasks done (or skipped), others still waiting: in progress.
        return "running" if completed else "queued"
    if completed == 0 and any(status == "cancelled" for status in statuses) and not any(
        status in {"partial", "failed"} for status in statuses
    ):
        return "cancelled"
    if completed == 0 and all(status in {"failed", "skipped"} for status in statuses):
        return "failed"
    return "partial"


def refresh_plan(plan: dict[str, object]) -> dict[str, object]:
    """Recompute group statuses, counts, timings and the root ``counts`` in place."""
    group_counts = empty_counts()
    task_counts = empty_counts()
    for group in plan.get("groups") or []:
        if not isinstance(group, dict):
            continue
        tasks = [task for task in group.get("tasks") or [] if isinstance(task, dict)]
        counts = empty_counts()
        started: list[str] = []
        finished: list[str] = []
        artifact_total = 0
        artifact_known = False
        for task in tasks:
            status = str(task.get("status") or "queued")
            counts["total"] += 1
            counts[status] = counts.get(status, 0) + 1
            task_counts["total"] += 1
            task_counts[status] = task_counts.get(status, 0) + 1
            if task.get("started_at"):
                started.append(str(task["started_at"]))
            if task.get("finished_at"):
                finished.append(str(task["finished_at"]))
            if isinstance(task.get("artifact_count"), int):
                artifact_total += int(task["artifact_count"])
                artifact_known = True
        status = derive_group_status([str(task.get("status") or "queued") for task in tasks])
        group["status"] = status
        group["counts"] = counts
        group["started_at"] = min(started) if started else None
        all_terminal = all(str(task.get("status")) in TERMINAL_TASK_STATUSES for task in tasks)
        group["finished_at"] = max(finished) if finished and all_terminal else None
        start_at = parse_utc(group["started_at"])
        end_at = parse_utc(group["finished_at"])
        group["duration_ms"] = (
            max(0, int((end_at - start_at).total_seconds() * 1000)) if start_at and end_at else None
        )
        group["artifact_count"] = artifact_total if artifact_known else None
        group_counts["total"] += 1
        group_counts[status] = group_counts.get(status, 0) + 1
    plan["counts"] = {"groups": group_counts, "tasks": task_counts}
    plan["updated_at"] = utc_now()
    return plan


def plan_counts_brief(plan: Mapping[str, object] | None) -> dict[str, int] | None:
    """``{groups, tasks, completed, partial, failed, skipped, cancelled, running, queued}`` (task counts)."""
    if not isinstance(plan, Mapping):
        return None
    counts = plan.get("counts") if isinstance(plan.get("counts"), Mapping) else {}
    groups = counts.get("groups") if isinstance(counts.get("groups"), Mapping) else {}
    tasks = counts.get("tasks") if isinstance(counts.get("tasks"), Mapping) else {}
    brief = {"groups": int(groups.get("total") or 0), "tasks": int(tasks.get("total") or 0)}
    for status in ("completed", "partial", "failed", "skipped", "cancelled", "running", "queued"):
        brief[status] = int(tasks.get(status) or 0)
    brief["groups_done"] = sum(
        int(groups.get(status) or 0) for status in ("completed", "partial", "failed", "skipped", "cancelled")
    )
    return brief


def plan_outcome(plan: Mapping[str, object]) -> str:
    """``complete`` when every task that was to run ended completely, else ``partial`` (``cancelled`` for a cancelled run)."""
    control = plan.get("control") if isinstance(plan.get("control"), Mapping) else {}
    if control.get("cancel_all_at"):
        return "cancelled"
    for task in iter_tasks(plan):
        status = task.get("status")
        if status in UNFINISHED_TASK_STATUSES or skipped_at_run_time(task):
            return "partial"
    return "complete"


def skipped_at_run_time(task: Mapping[str, object]) -> bool:
    """A task the examiner left out while the run was going (one left out before the start was never asked for)."""
    return (
        task.get("status") == "skipped"
        and task.get("requested_by") is not None
        and task.get("reason") not in (REASON_PRE_RUN, REASON_OPTION_OFF)
    )


def unfinished_tasks(plan: Mapping[str, object]) -> list[dict[str, object]]:
    """The tasks that make a finished run partial, in plan order; for a run that stopped also those it never reached."""
    unfinished = UNFINISHED_TASK_STATUSES | ({"queued"} if plan.get("outcome") in {"interrupted", "failed"} else set())
    return [task for task in iter_tasks(plan) if task.get("status") in unfinished or skipped_at_run_time(task)]


def recorded_plan_outcome(plan: Mapping[str, object]) -> str | None:
    """The outcome of a stored plan: ``complete`` only when its own tasks agree."""
    outcome = plan.get("outcome")
    # WHY: runs recorded before failed tasks counted say "complete" in the same run-plan-v1 format, evidence missing or not.
    return plan_outcome(plan) if outcome == "complete" else str(outcome) if outcome else None


def lacks_evidence_only(plan: Mapping[str, object]) -> bool:
    """Whether all that a finished run is missing is evidence it could not read: every task ran to its end."""
    return recorded_plan_outcome(plan) == "partial" and all(
        task.get("reason") in (REASON_SOURCE_NOT_READ, REASON_UNREAD_PARTITION) for task in unfinished_tasks(plan)
    )


def settled_run_plan(summary: Mapping[str, object]) -> dict[str, object] | None:
    """The plan of a finished run's ``summary`` with the outcome its stages support.

    A run from before run plans gets one that holds its failed steps only; ``None`` when it has neither.
    The silent-failure step is left out: its status is what the check found, not whether it ran.
    """
    plan = summary.get("plan")
    steps = summary.get("steps")
    failed = {
        str(step.get("name")).removeprefix("artifacts-")
        for step in (steps if isinstance(steps, list) else [])
        if isinstance(step, Mapping)
        and step.get("name") != "silent-failure-detector"
        and (step.get("status") == "failed" or (step.get("status") == "failed_isolated" and not step.get("artifact_count")))
    }
    if not isinstance(plan, Mapping):
        tasks = [{"id": name, "label": TASK_LABELS.get(name, name), "status": "failed"} for name in sorted(failed)]
        return {"outcome": "partial", "groups": [{"label": "처리 단계", "tasks": tasks}]} if tasks else None
    settled = dict(plan)
    # WHY: earlier run records call a failed analysis stage completed; its step row is the only evidence that it failed.
    lost = [
        task
        for task in iter_tasks(plan)
        if task.get("type") == "stage" and task.get("status") == "completed" and task.get("id") in failed
    ]
    if lost:
        settled = copy.deepcopy(settled)
        for task in lost:
            (find_task(settled, str(task["id"])) or {})["status"] = "failed"
        refresh_plan(settled)
        settled["updated_at"] = plan.get("updated_at")
    settled["outcome"] = recorded_plan_outcome(settled)
    return settled


# WHY: these count what the file listing could not open: the files of such a folder are in no list at all, and of a
# listed file that did not open no byte of evidence was read.
UNREAD_REASONS = frozenset({"directory-unreadable", "stat-error", "file-unreadable"})


def read_in_part(summary: Mapping[str, object]) -> bool:
    """Whether the run met evidence it could not read, or not to its end, though its stages all ran.

    That is a parser error of a collector, a folder or file the listing could not open, and a document, ZIP file or
    Outlook mailbox that did not open or is damaged. A password, a size limit and a format Rapid does not read are
    limits the run states on their own.
    """
    steps = summary.get("steps")
    if any(isinstance(step, Mapping) and step.get("parser_error_count") for step in (steps if isinstance(steps, list) else [])):
        return True
    disclosures = _mapping(summary.get("disclosures"))
    counts = _mapping(_mapping(disclosures.get("files")).get("exclusion_reason_counts"))
    return any(counts.get(reason) for reason in UNREAD_REASONS) or unread_document_count(_mapping(disclosures.get("documents"))) > 0


def unread_document_count(documents: Mapping[str, object]) -> int:
    """The documents of ``disclosures.documents`` that did not open or are damaged.

    A run recorded before these were named has only the number of failed extractions."""
    unread = documents.get("unread_files") or documents.get("unread")
    if isinstance(unread, Mapping):
        return int(unread.get("failure_count", unread.get("count")) or 0)
    return int(_mapping(documents.get("text_status_counts")).get("error") or 0)  # type: ignore[call-overload]


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def summary_outcome(summary: Mapping[str, object]) -> str | None:
    """How a run ended, for the console, the reports and the command line alike; ``None`` for a run without a plan.

    ``partial`` is also a run whose stages all finished but which met evidence it could not read (:func:`read_in_part`).
    """
    plan = settled_run_plan(summary)
    outcome = str(plan["outcome"]) if plan and plan["outcome"] else None
    return "partial" if outcome == "complete" and read_in_part(summary) else outcome


def incomplete_run_failure(summary: Mapping[str, object]) -> Failure:
    """Why the finished run of ``summary`` is partial: the stages that did not end, else the evidence that was not read."""
    plan = settled_run_plan(summary) or {}
    return READ_IN_PART if plan.get("outcome") == "complete" else partial_result_failure(unfinished_tasks(plan))


def interrupted_plan_view(plan: Mapping[str, object], *, at: str | None = None) -> dict[str, object]:
    """Copy of ``plan`` as served after its run process died (the file is not rewritten)."""
    view = copy.deepcopy(dict(plan))
    for task in iter_tasks(view):
        if task.get("status") == "running":
            rows = int(task.get("rows_so_far") or 0)
            task["status"] = "partial" if rows > 0 else "cancelled"
            task["reason"] = REASON_INTERRUPTED
            task["finished_at"] = task.get("finished_at") or at
    view["outcome"] = "interrupted"
    refresh_plan(view)
    if at:
        view["updated_at"] = at
    return view
