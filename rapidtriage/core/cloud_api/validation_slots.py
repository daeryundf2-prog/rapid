"""Evidence slots of the cloud API and credential validation plans."""

from __future__ import annotations


def evidence_slot(
    slot_id: str,
    complete: bool,
    evidence: list[str],
    *,
    blocker: str,
    otherwise: str,
    external: bool = False,
    required: str = "",
) -> dict[str, object]:
    """Slot the collection can complete; it blocks until then."""
    return {
        "slot_id": slot_id,
        "status": "complete" if complete else otherwise,
        "ready": complete,
        "blocking": not complete,
        "external_evidence_required": external and not complete,
        "blocker_id": blocker,
        "evidence": evidence,
        "required_before_report": required,
    }


def external_slot(
    slot_id: str,
    evidence: list[str],
    *,
    blocker: str,
    required: str,
    status: str = "external-required",
) -> dict[str, object]:
    """Slot that always blocks until outside evidence is attached."""
    return {
        "slot_id": slot_id,
        "status": status,
        "ready": False,
        "blocking": True,
        "external_evidence_required": True,
        "blocker_id": blocker,
        "evidence": evidence,
        "required_before_report": required,
    }
