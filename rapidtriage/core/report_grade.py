"""Shared pieces of the report-grade validation plans and the evidence mappings they read."""

from __future__ import annotations

from collections.abc import Mapping, Sequence


def as_mapping(value: object) -> Mapping[str, object]:
    """``value`` when it is a mapping, else an empty one."""
    return value if isinstance(value, Mapping) else {}


def as_list(value: object) -> list[object]:
    """``value`` when it is a list, else an empty one."""
    return value if isinstance(value, list) else []


def validation_slot(
    slot_id: str, *, ready: bool, evidence: str, blocker_id: str, operator_action: str
) -> dict[str, object]:
    """One validation-plan slot; only an open slot names its blocker."""
    row: dict[str, object] = {
        "slot_id": slot_id,
        "status": "complete" if ready else "external-required",
        "evidence": evidence,
    }
    if not ready:
        row["blocker_id"] = blocker_id
    row["operator_action"] = operator_action
    return row


def validation_slot_outcome(slots: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """The plan fields that follow from its slots."""
    blockers = sorted({str(row["blocker_id"]) for row in slots if row["status"] != "complete"})
    ready_count = sum(1 for row in slots if row["status"] == "complete")
    return {
        "ready_slot_count": ready_count,
        "blocking_slot_count": len(slots) - ready_count,
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": slots,
        "blockers": blockers,
    }


def validation_plan_fields(
    prefix: str, plan: Mapping[str, object], *, present: bool | None = None
) -> dict[str, object]:
    """The hash and slot counts of ``plan`` under ``prefix``; ``present`` defaults to a non-empty plan."""
    return {
        f"{prefix}_report_grade_validation_plan_present": bool(plan) if present is None else present,
        f"{prefix}_report_grade_validation_plan_hash": str(plan.get("validation_plan_sha256") or ""),
        f"{prefix}_report_grade_ready_slot_count": int(plan.get("ready_slot_count") or 0),
        f"{prefix}_report_grade_blocking_slot_count": int(plan.get("blocking_slot_count") or 0),
    }
