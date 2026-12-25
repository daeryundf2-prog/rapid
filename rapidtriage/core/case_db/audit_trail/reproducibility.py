"""Digest of the exported report items and citations, the same for the same case content."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..helpers import stable_payload_sha256


def build_report_reproducibility_manifest(
    items: Sequence[Mapping[str, object]],
    citation_index: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    return {
        "status": "deterministic-export-manifest",
        "stable_payload_sha256": stable_payload_sha256({"items": items, "citation_index": citation_index}),
        "stable_item_count": len(items),
        "citation_count": len(citation_index),
        "deterministic_sort": "review include flag, updated_at, id; citation index sorted by citation_id",
        "volatile_fields": ["generated_at", "database path", "case updated_at"],
    }
