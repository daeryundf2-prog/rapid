"""Trusted diff of two keyed row sets: missing, unexpected and changed rows."""

from __future__ import annotations

from collections.abc import Mapping


def indexed_trusted_diff(
    rapid_index: Mapping[str, Mapping[str, object]],
    trusted_index: Mapping[str, Mapping[str, object]],
    *,
    profile: str,
    item_number: int,
    trusted_tool: str,
) -> dict[str, object]:
    missing = sorted(key for key in trusted_index if key not in rapid_index)
    unexpected = sorted(key for key in rapid_index if key not in trusted_index)
    mismatched = [
        {"key": key, "rapid": rapid_index[key], "trusted": trusted_index[key]}
        for key in sorted(set(rapid_index).intersection(trusted_index))
        if rapid_index[key] != trusted_index[key]
    ]
    status = "pass" if trusted_index and not missing and not unexpected and not mismatched else "fail"
    return {
        "profile": profile,
        "item_number": item_number,
        "trusted_tool": trusted_tool,
        "status": status,
        "rapid_count": len(rapid_index),
        "trusted_count": len(trusted_index),
        "missing": missing,
        "unexpected": unexpected,
        "mismatched": mismatched,
        "commercial_gap_ids": [f"#{item_number}"],
        "commercial_claim_allowed": status == "pass",
    }
