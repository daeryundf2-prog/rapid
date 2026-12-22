"""Slots of the report-grade validation plans: evidence the export carries and evidence still missing."""

from __future__ import annotations

from collections.abc import Mapping


def ready_slot(slot_id: str, evidence: Mapping[str, object]) -> dict[str, object]:
    return {"slot_id": slot_id, "status": "complete", "evidence": evidence}


def blocked_slot(slot_id: str, blocker: str, required_evidence: str) -> dict[str, object]:
    """A gap this tool or its regression evidence has to close."""
    return {"slot_id": slot_id, "status": "blocked", "blocker": blocker, "required_evidence": required_evidence}


def external_slot(slot_id: str, blocker: str, required_evidence: str) -> dict[str, object]:
    """Evidence only a source outside this tool can supply."""
    return {"slot_id": slot_id, "status": "external-required", "blocker": blocker, "required_evidence": required_evidence}
