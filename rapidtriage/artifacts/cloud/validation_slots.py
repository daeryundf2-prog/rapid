"""Evidence slots of the provider report-grade validation plans."""

from __future__ import annotations

from collections.abc import Mapping, Sequence


def row_slot(
    slot_id: str,
    present: object,
    *,
    evidence: Mapping[str, object],
    required_before_report: Sequence[str],
    applies: bool = True,
    missing_status: str = "missing",
) -> dict[str, object]:
    """Slot the row itself can complete; it blocks while its evidence is absent and the slot applies."""
    if not applies:
        status = "not-applicable"
    else:
        status = "complete" if present else missing_status
    return {
        "id": slot_id,
        "status": status,
        "blocking": applies and not present,
        "evidence": evidence,
        "required_before_report": required_before_report,
    }


def external_slot(
    slot_id: str,
    pending_status: str,
    *,
    evidence: Mapping[str, object],
    required_before_report: Sequence[str],
    applies: bool = True,
) -> dict[str, object]:
    """Slot only outside evidence can complete; it blocks whenever it applies."""
    return {
        "id": slot_id,
        "status": pending_status if applies else "not-applicable",
        "blocking": applies,
        "evidence": evidence,
        "required_before_report": required_before_report,
    }
