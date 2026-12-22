"""Which plan tasks a control request changes."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .catalog import (
    MESSAGE_ALREADY_FINISHED,
    MESSAGE_ALREADY_STARTED,
    MESSAGE_NO_QUEUED,
    MESSAGE_NOT_CANCELLABLE,
    MESSAGE_REPORT_STARTED,
    MESSAGE_UNKNOWN_GROUP,
    MESSAGE_UNKNOWN_TASK,
)
from .status import find_group, find_task, iter_tasks


def control_targets(
    plan: Mapping[str, object], targets: Sequence[Mapping[str, object]]
) -> tuple[list[tuple[dict[str, object], list[dict[str, object]]]], list[dict[str, object]]]:
    """Resolve ``[{group}|{task}]`` targets to plan tasks; unknown targets are rejected."""
    resolved: list[tuple[dict[str, object], list[dict[str, object]]]] = []
    rejected: list[dict[str, object]] = []
    for raw in targets:
        target = {key: str(value) for key, value in dict(raw).items() if key in {"group", "task"} and value}
        if "task" in target:
            task = find_task(plan, target["task"])
            if task is None:
                rejected.append({"target": target, "reason": MESSAGE_UNKNOWN_TASK.format(target["task"])})
                continue
            resolved.append((target, [task]))
        elif "group" in target:
            group = find_group(plan, target["group"])
            if group is None:
                rejected.append({"target": target, "reason": MESSAGE_UNKNOWN_GROUP.format(target["group"])})
                continue
            resolved.append((target, [task for task in group.get("tasks") or [] if isinstance(task, dict)]))
        else:
            rejected.append({"target": dict(raw), "reason": "대상은 group 또는 task여야 합니다"})
    return resolved, rejected


def report_started(plan: Mapping[str, object]) -> bool:
    """``True`` once the ``report`` task left ``queued`` (summary/report/audit being written)."""
    task = find_task(plan, "report")
    return task is not None and str(task.get("status") or "queued") != "queued"


def evaluate_control(
    plan: Mapping[str, object], action: str, targets: Sequence[Mapping[str, object]] = ()
) -> tuple[list[dict[str, object]], list[dict[str, object]], dict[str, str]]:
    """``(accepted targets, rejected [{target, reason}], {task id: effect})`` without mutating ``plan``.

    ``effect`` is ``skip`` (queued -> skipped), ``cancel-queued`` (queued ->
    cancelled) or ``cancel-running`` (cancel event for a running task).
    ``cancel_all``/``finish`` take no targets and are accepted until the
    ``report`` task starts; after that they are rejected (``이미 끝난 태스크``)
    so the plan outcome and the progress status never disagree.
    """
    effects: dict[str, str] = {}
    if action in {"cancel_all", "finish"} and report_started(plan):
        # The summary/report/audit are being written: the run outcome is settled.
        return [], [{"target": {}, "reason": MESSAGE_REPORT_STARTED.format(action)}], effects
    if action == "cancel_all":
        for task in iter_tasks(plan):
            if task.get("id") == "report":
                continue
            if task.get("status") == "queued":
                effects[str(task["id"])] = "cancel-queued"
            elif task.get("status") == "running":
                effects[str(task["id"])] = "cancel-running"
        return [], [], effects
    if action == "finish":
        for task in iter_tasks(plan):
            if task.get("type") == "provider" and task.get("status") == "queued":
                effects[str(task["id"])] = "cancel-queued"
        return [], [], effects
    resolved, rejected = control_targets(plan, targets)
    accepted: list[dict[str, object]] = []
    for target, tasks in resolved:
        target_effects: dict[str, str] = {}
        reason = MESSAGE_ALREADY_FINISHED
        for task in tasks:
            task_id = str(task.get("id"))
            status = str(task.get("status") or "")
            if not task.get("skippable", True):
                if "task" in target:
                    reason = MESSAGE_NOT_CANCELLABLE.format(task_id)
                continue
            if action == "skip":
                if status == "queued":
                    target_effects[task_id] = "skip"
                elif status == "running":
                    reason = MESSAGE_ALREADY_STARTED
            elif action == "cancel":
                if status == "queued":
                    target_effects[task_id] = "cancel-queued"
                elif status == "running":
                    target_effects[task_id] = "cancel-running"
        if target_effects:
            accepted.append(target)
            effects.update(target_effects)
        else:
            if "group" in target and reason == MESSAGE_ALREADY_FINISHED and action == "skip":
                reason = MESSAGE_NO_QUEUED if any(task.get("status") == "running" for task in tasks) else reason
            rejected.append({"target": target, "reason": reason})
    return accepted, rejected, effects
