"""Trusted-diff comparison of integrity values."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence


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
    return mismatches


def normalize_integrity_value(value: object) -> object:
    if isinstance(value, (list, tuple)):
        return sorted(json.dumps(item, ensure_ascii=False, sort_keys=True, default=str) for item in value)
    if isinstance(value, Mapping):
        return json.dumps(dict(value), ensure_ascii=False, sort_keys=True, default=str)
    return value
