"""Typed access to a row's details and the content hash of Android manifests."""

from __future__ import annotations

from .._shared import stable_text_or_json_sha256


def seal_manifest(manifest: dict[str, object]) -> dict[str, object]:
    """Add the hash of the finished manifest to it."""
    manifest["manifest_sha256"] = stable_text_or_json_sha256(manifest)
    return manifest


def evidence_slot_summary(evidence_slots: list[dict[str, object]]) -> dict[str, object]:
    """The slots of a plan with the ids and counts of the ready and the blocking ones."""
    ready = [
        str(slot.get("id"))
        for slot in evidence_slots
        if str(slot.get("status", "")).startswith("complete")
        or str(slot.get("status")) == "not-applicable-or-not-sqlite"
    ]
    blocking = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    return {
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready,
        "blocking_slot_ids": blocking,
        "ready_slot_count": len(ready),
        "blocking_slot_count": len(blocking),
    }
