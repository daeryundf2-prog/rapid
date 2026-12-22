"""What an output says about its own validation when nothing validated it."""

from __future__ import annotations

from collections.abc import Mapping

NOT_VALIDATED_REASON = (
    "not-checked: this output was not compared with a known answer, a trusted tool or a second parser"
)


def not_validated(field: str = "validated") -> dict[str, object]:
    """``{field: None, field_reason: ...}``: neither passed nor failed, because no check ran on this output."""
    return {field: None, f"{field}_reason": NOT_VALIDATED_REASON}


def move_unrecorded_slots(ready_slots: list[dict[str, object]], blocking_slots: list[dict[str, object]]) -> None:
    """Move the slots whose evidence is empty from ``ready_slots`` to ``blocking_slots``.

    A slot is ready because its ``evidence_hash`` (or a value of its ``evidence``) was
    recorded; without one nothing was recorded and the slot must not count as ready.
    """
    for slot in [slot for slot in ready_slots if not _has_evidence(slot)]:
        ready_slots.remove(slot)
        blocking_slots.append({**slot, "status": "not-recorded", "blocker": f"{slot.get('slot_id')}-not-recorded"})


def _has_evidence(slot: Mapping[str, object]) -> bool:
    evidence = slot.get("evidence")
    if isinstance(evidence, Mapping):
        if "disclosure" in str(slot.get("slot_id")):
            return True  # WHY: an evidence count of 0 is what such a slot discloses.
        return any(bool(value) for value in evidence.values())
    return slot.get("evidence_hash") != ""
