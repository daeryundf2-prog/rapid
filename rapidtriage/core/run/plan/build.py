"""Build a run plan from the mode, options and skips."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from ...task_labels import TASK_LABELS
from ..profiles import RUN_PROFILES
from .catalog import (
    CONTROL_ACTORS,
    GROUP_CATALOG,
    MEMORY_RESIDUE_TASK,
    MESSAGE_UNKNOWN_GROUP,
    MESSAGE_UNKNOWN_TASK,
    MESSAGE_UNSKIPPABLE_GROUP,
    MESSAGE_UNSKIPPABLE_TASK,
    PLAN_VERSION,
    PROVIDER_GROUPS,
    REASON_CASE_DB_OFF,
    REASON_OPTION_OFF,
    REASON_PRE_RUN,
    STAGE_TASK_IDS,
    UNSKIPPABLE_GROUPS,
    UNSKIPPABLE_TASKS,
    PlanTargetError,
    builtin_provider_kinds,
)
from .clock import utc_now
from .status import refresh_plan


def plan_groups(profile_kinds: Sequence[str], provider_kinds: Sequence[str] | None = None) -> list[tuple[str, str, list[str]]]:
    """``(group id, label, task ids)`` for a run whose profile schedules ``profile_kinds``."""
    in_profile = [str(kind) for kind in profile_kinds]
    profile_set = set(in_profile)
    registered = list(provider_kinds) if provider_kinds is not None else builtin_provider_kinds()
    outside = [kind for kind in registered if kind not in profile_set]
    groups: list[tuple[str, str, list[str]]] = []
    placed: set[str] = set()
    for group_id, label, task_ids in GROUP_CATALOG:
        if group_id == "manifest":
            unplaced = [kind for kind in in_profile if kind not in PROVIDER_GROUPS and kind not in placed]
            tasks = [*unplaced, *outside, "manifest"]
            placed.update(unplaced)
        else:
            tasks = [task for task in task_ids if task in STAGE_TASK_IDS or task in profile_set]
            placed.update(task for task in tasks if task not in STAGE_TASK_IDS)
        groups.append((group_id, label, tasks))
    return groups


def _profile_kinds(mode: str) -> tuple[str, ...]:
    profile = RUN_PROFILES.get(str(mode).lower())
    if profile is None:
        raise PlanTargetError(f"지원하지 않는 모드입니다: {mode}")
    return profile.artifacts_kinds


def _memory_residue_enabled(mode: str, requested: bool | None) -> bool:
    if requested is not None:
        return requested
    profile = RUN_PROFILES.get(str(mode).lower())
    return profile is not None and "memory-dumps" in profile.file_scan_categories


def validate_skip_targets(
    mode: str,
    skip_groups: Iterable[str] = (),
    skip_tasks: Iterable[str] = (),
    *,
    provider_kinds: Sequence[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Normalized ``(skip_groups, skip_tasks)``; raises :class:`PlanTargetError` (Korean)."""
    groups = plan_groups(_profile_kinds(mode), provider_kinds)
    group_ids = {group_id for group_id, _label, _tasks in groups}
    task_ids = {task for _group, _label, tasks in groups for task in tasks}
    normalized_groups: list[str] = []
    for raw in skip_groups:
        group_id = str(raw).strip()
        if not group_id:
            continue
        if group_id not in group_ids:
            raise PlanTargetError(MESSAGE_UNKNOWN_GROUP.format(group_id))
        if group_id in UNSKIPPABLE_GROUPS:
            raise PlanTargetError(MESSAGE_UNSKIPPABLE_GROUP.format(group_id))
        if group_id not in normalized_groups:
            normalized_groups.append(group_id)
    normalized_tasks: list[str] = []
    for raw in skip_tasks:
        task_id = str(raw).strip()
        if not task_id:
            continue
        if task_id not in task_ids:
            raise PlanTargetError(MESSAGE_UNKNOWN_TASK.format(task_id))
        if task_id in UNSKIPPABLE_TASKS:
            raise PlanTargetError(MESSAGE_UNSKIPPABLE_TASK.format(task_id))
        if task_id not in normalized_tasks:
            normalized_tasks.append(task_id)
    return normalized_groups, normalized_tasks


def _new_task(task_id: str, group_id: str, order: int) -> dict[str, object]:
    return {
        "id": task_id,
        "group": group_id,
        "label": TASK_LABELS.get(task_id, task_id),
        "type": "stage" if task_id in STAGE_TASK_IDS else "provider",
        "status": "queued",
        "reused": False,
        "queued_order": order,
        "started_at": None,
        "finished_at": None,
        "duration_ms": None,
        "artifact_count": None,
        "rows_so_far": 0,
        "output": None,
        "message": "",
        "reason": None,
        "requested_by": None,
        "parser_error_count": 0,
        "skippable": task_id not in UNSKIPPABLE_TASKS and group_id not in UNSKIPPABLE_GROUPS,
    }


def build_run_plan(
    *,
    mode: str,
    run_root: str = "",
    carve: bool = False,
    extract: bool = False,
    case_db: bool = True,
    skip_groups: Iterable[str] = (),
    skip_tasks: Iterable[str] = (),
    provider_kinds: Sequence[str] | None = None,
    actor: str = "cli",
    profile_kinds: Sequence[str] | None = None,
    memory_residue: bool | None = None,
) -> dict[str, object]:
    """A fresh plan (every task ``queued``; pre-run skips and switched-off options ``skipped``)."""
    kinds = tuple(profile_kinds) if profile_kinds is not None else _profile_kinds(mode)
    memory_residue = _memory_residue_enabled(mode, memory_residue)
    groups_spec = plan_groups(kinds, provider_kinds)
    if profile_kinds is None:
        normalized_groups, normalized_tasks = validate_skip_targets(
            mode, skip_groups, skip_tasks, provider_kinds=provider_kinds
        )
    else:
        normalized_groups = [str(item) for item in skip_groups if str(item)]
        normalized_tasks = [str(item) for item in skip_tasks if str(item)]
    now = utc_now()
    requested = {"actor": actor if actor in CONTROL_ACTORS else "cli", "at": now}
    groups: list[dict[str, object]] = []
    order = 0
    for group_id, label, task_ids in groups_spec:
        tasks: list[dict[str, object]] = []
        for task_id in task_ids:
            task = _new_task(task_id, group_id, order)
            order += 1
            if group_id in normalized_groups or task_id in normalized_tasks:
                if task["skippable"]:
                    task.update(status="skipped", reason=REASON_PRE_RUN, requested_by=dict(requested))
            elif (
                (task_id == "carve" and not carve)
                or (task_id in {"docs-extract", "files-extract"} and not extract)
                or (task_id == MEMORY_RESIDUE_TASK and not memory_residue)
            ):
                task.update(status="skipped", reason=REASON_OPTION_OFF)
                if task_id == MEMORY_RESIDUE_TASK and _memory_residue_enabled(mode, None):
                    task["requested_by"] = dict(requested)
            elif task_id == "persist" and not case_db:
                task.update(status="skipped", reason=REASON_CASE_DB_OFF)
            tasks.append(task)
        groups.append(
            {
                "id": group_id,
                "label": label,
                "status": "queued",
                "skippable": group_id not in UNSKIPPABLE_GROUPS,
                "counts": {},
                "started_at": None,
                "finished_at": None,
                "duration_ms": None,
                "artifact_count": None,
                "tasks": tasks,
            }
        )
    plan: dict[str, object] = {
        "command": "run-plan",
        "version": PLAN_VERSION,
        "run_root": str(run_root),
        "mode": str(mode).lower(),
        "options": {
            "memory_residue": memory_residue,
            "carve": bool(carve),
            "extract": bool(extract),
            "case_db": bool(case_db),
            "skip_groups": normalized_groups,
            "skip_tasks": normalized_tasks,
        },
        "outcome": None,
        "control": {"cancel_all_at": None, "finish_at": None, "requests": []},
        "counts": {},
        "groups": groups,
        "started_at": now,
        "updated_at": now,
    }
    refresh_plan(plan)
    return plan


def plan_preview(
    mode: str,
    *,
    carve: bool = False,
    extract: bool = False,
    case_db: bool = True,
    input_kind: str | None = None,
    memory_residue: bool | None = None,
    provider_kinds: Sequence[str] | None = None,
) -> dict[str, object]:
    """Group checklist for the run dialog (no file access beyond the provider registry)."""
    groups = plan_groups(_profile_kinds(mode), provider_kinds)
    memory_residue = _memory_residue_enabled(mode, memory_residue)
    rows: list[dict[str, object]] = []
    for group_id, label, task_ids in groups:
        default_on = True
        if group_id == "carve":
            default_on = bool(carve)
        elif group_id == "extract":
            default_on = bool(extract)
        elif group_id == "persist":
            default_on = bool(case_db)
        elif group_id == "manifest" and task_ids == ["manifest"]:
            default_on = True
        rows.append(
            {
                "id": group_id,
                "label": label,
                "default_on": default_on,
                "skippable": group_id not in UNSKIPPABLE_GROUPS,
                "tasks": [
                    {"id": task_id, "label": TASK_LABELS.get(task_id, task_id),
                     **({"default_on": memory_residue} if task_id == MEMORY_RESIDUE_TASK else {})}
                    for task_id in task_ids
                ],
            }
        )
    profile = RUN_PROFILES.get(str(mode).lower())
    return {"mode": str(mode).lower(), "input_kind": input_kind or None, "groups": rows, "keywords": list(profile.keywords) if profile else []}
