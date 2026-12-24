"""Trusted-diff comparison of integrity values."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ...evidence_text import json_text


def normalized_mismatches(
    rapid: Mapping[str, object],
    trusted: Mapping[str, object],
    fields: Sequence[str],
) -> list[dict[str, object]]:
    """Fields whose values differ once lists are order-free and mappings are canonical JSON."""
    mismatches = []
    for field in fields:
        rapid_value = normalize_integrity_value(rapid.get(field))
        trusted_value = normalize_integrity_value(trusted.get(field))
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    if not any(trusted.get(field) for field in fields):
        # WHY: two empty evidence integrity records have no differing field; without a reference value nothing was compared.
        mismatches.append({"field": "trusted-manifest", "rapid": "present", "trusted": None})
    return mismatches


def normalize_integrity_value(value: object) -> object:
    if isinstance(value, (list, tuple)):
        return sorted(json_text(item, sort_keys=True, default=str) for item in value)
    if isinstance(value, Mapping):
        return json_text(dict(value), sort_keys=True, default=str)
    return value
