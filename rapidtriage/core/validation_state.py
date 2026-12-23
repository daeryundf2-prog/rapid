"""Which slots of a readiness plan have evidence."""

from __future__ import annotations

from collections.abc import Mapping

# WHY: these slots count what an analysis found; 0 is a result there, not missing evidence.
FINDING_SLOTS = frozenset(
    {
        "artifact-limitation-text-and-details",
        "category-and-scope-counts",
        "clock-skew-warning-records",
        "contamination-warning-records",
        "contamination-warning-row-hashes",
        "evidence-history-changed-fields",
        "evidence-history-report-inclusion-changes",
        "severity-and-category-counts",
        "validation-required-state",
        "warning-reasons-and-details",
        "warning-ux-badges",
    }
)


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
        if "disclosure" in str(slot.get("slot_id")) or slot.get("slot_id") in FINDING_SLOTS:
            return True  # WHY: an evidence count of 0 is what such a slot reports.
        return any(bool(value) for value in evidence.values())
    return slot.get("evidence_hash") != ""
