"""Evidence slots and content hashes of the messenger manifests."""

from __future__ import annotations

from .helpers import stable_mobile_sha256


def seal_manifest(manifest: dict[str, object], key: str = "manifest_sha256") -> dict[str, object]:
    """Add the hash of the finished manifest to it under ``key``."""
    manifest[key] = stable_mobile_sha256(manifest)
    return manifest


def evidence_slot_summary(evidence_slots: list[dict[str, object]]) -> dict[str, object]:
    """The slots of a plan with the ids and counts of the ready and the blocking ones."""
    ready = [str(slot.get("id")) for slot in evidence_slots if str(slot.get("status", "")).startswith("complete")]
    blocking = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    return {
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready,
        "blocking_slot_ids": blocking,
        "ready_slot_count": len(ready),
        "blocking_slot_count": len(blocking),
    }
