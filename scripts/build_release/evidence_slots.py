"""Evidence slot rows, slot matrix and the ready/blocking slot lists of a report-grade plan."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence

from .hashing import stable_release_sha256


def build_release_evidence_slot_matrix(
    *,
    item_number: int,
    slots: dict[str, object],
    artifact_hashes: list[dict[str, object]],
) -> dict[str, object]:
    rows = []
    for name, slot in sorted(slots.items()):
        slot_payload = slot if isinstance(slot, dict) else {}
        row_core = {
            "slot_name": name,
            "status": str(slot_payload.get("status") or ""),
            "expected_material_hash": stable_release_sha256(str(slot_payload.get("expected_material") or "")),
            "required_before_commercial_claim": bool(slot_payload.get("required_before_commercial_claim")),
            "attached": str(slot_payload.get("status") or "") not in {"", "not-attached", "operator-owned"},
        }
        rows.append({**row_core, "row_hash": stable_release_sha256(row_core)})
    matrix: dict[str, object] = {
        "profile_version": "release-evidence-slot-matrix-v1",
        "item_number": item_number,
        "slot_count": len(rows),
        "rows": rows,
        "artifact_hash_count": len(artifact_hashes),
        "artifact_hash_set_hash": stable_release_sha256(artifact_hashes),
        "missing_required_slot_count": sum(
            1 for row in rows if row["required_before_commercial_claim"] and not row["attached"]
        ),
        "commercial_claim_allowed": False,
    }
    matrix["matrix_hash"] = stable_release_sha256(matrix)
    return matrix


def release_artifact_hash_rows(artifacts: list[dict[str, object]]) -> list[dict[str, object]]:
    return [
        {
            "name": artifact.get("name"),
            "size_bytes": artifact.get("size_bytes"),
            "sha256": artifact.get("sha256"),
        }
        for artifact in artifacts
        if artifact.get("name")
    ]


def plan_slots(
    default_owner: str,
) -> tuple[list[dict[str, object]], list[dict[str, object]], Callable[[str, str, str], None], Callable[..., None]]:
    """Return empty ready and blocking slot lists and the functions that append to them."""
    ready_slots: list[dict[str, object]] = []
    blocking_slots: list[dict[str, object]] = []

    def add_ready(slot_id: str, evidence: str, source: str) -> None:
        ready_slots.append(
            {
                "slot_id": slot_id,
                "status": "ready",
                "evidence": evidence,
                "source": source,
                "commercial_claim_material": False,
            }
        )

    def add_blocking(slot_id: str, blocker: str, required_evidence: str, owner: str = default_owner) -> None:
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "external-evidence-required",
                "blocker": blocker,
                "required_evidence": required_evidence,
                "owner": owner,
                "commercial_claim_material": True,
            }
        )

    return ready_slots, blocking_slots, add_ready, add_blocking


def add_unattached_slots(
    slots: Mapping[str, object],
    required_external_slots: Mapping[str, tuple[str, str]],
    add_blocking: Callable[..., None],
) -> None:
    """Block on every required external slot that has no attached material."""
    for slot_name, (blocker, required_evidence) in required_external_slots.items():
        slot = slots.get(slot_name)
        if not isinstance(slot, Mapping) or slot.get("status") != "attached":
            add_blocking(slot_name, blocker, required_evidence)


def document_blocking_slots(
    trusted_diff: Mapping[str, object],
    trusted_diff_slot: tuple[str, str, str],
    external_slots: Sequence[tuple[str, str, str]],
) -> list[dict[str, object]]:
    """List the open slots of an operations document as (slot id, blocker, required evidence) rows."""
    blocking_slots: list[dict[str, object]] = []
    if trusted_diff.get("status") != "pass":
        slot_id, blocker, required_evidence = trusted_diff_slot
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    for slot_id, blocker, required_evidence in external_slots:
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    return blocking_slots
