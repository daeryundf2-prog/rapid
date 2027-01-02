"""Evidence slots, blockers and content hashes shared by the mobile manifests and validation plans."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ...core.report_grade import as_mapping
from .._shared import optional_text
from .helpers import stable_mobile_sha256

VALIDATION_OUTPUT_ROOT = Path("<absolute-work-directory-outside-evidence>")
VALIDATION_OUTPUT_STEP = "Replace the work-directory placeholder in all commands with an absolute directory outside the evidence."


def seal_manifest(manifest: dict[str, object], key: str = "manifest_sha256") -> dict[str, object]:
    """Add the hash of the finished manifest to it under ``key``."""
    manifest[key] = stable_mobile_sha256(manifest)
    return manifest


def manifest_refs(details: Mapping[str, object], refs: Iterable[tuple[str, str]]) -> list[str]:
    """``<name>_sha256:<hash>`` for each ``(name, details key)`` whose manifest is attached and hashed."""
    digests = ((name, optional_text(as_mapping(details.get(key)).get("manifest_sha256"))) for name, key in refs)
    return [f"{name}_sha256:{digest}" for name, digest in digests if digest]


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


def report_slot_ids(evidence_slots: list[dict[str, object]]) -> tuple[list[object], list[object]]:
    """Ids of the complete slots, and of the incomplete ones a report requires."""
    ready, blocking = [], []
    for slot in evidence_slots:
        if str(slot.get("status", "")).startswith("complete"):
            ready.append(slot["id"])
        elif slot.get("required_before_report"):
            blocking.append(slot["id"])
    return ready, blocking


def validation_slot_blockers(validation_slots: Sequence[Mapping[str, object]]) -> list[str]:
    return sorted(
        {
            str(item.get("blocker_id"))
            for item in validation_slots
            if item.get("status") != "complete" and item.get("blocker_id")
        }
    )
