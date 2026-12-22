"""Results of comparing a Rapid payload with a trusted tool's payload."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence


def missing_trusted_diff(gap_id: str, blocker: str, *, trusted_tool: str) -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [gap_id],
        "blocker": blocker,
        "required_trusted_tool": trusted_tool,
    }


def trusted_diff_result(
    *,
    trusted_tools: Collection[str],
    gap_id: str,
    blocker: str,
    trusted_tool: str,
    compared_fields: Sequence[str],
    mismatches: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    """``pass`` only without mismatches and with a tool in ``trusted_tools``."""
    status = "pass" if not mismatches and trusted_tool in trusted_tools else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [gap_id],
        "compared_fields": list(compared_fields),
        "mismatches": [dict(item) for item in mismatches],
        "blocker": None if status == "pass" else blocker,
    }


def exact_mismatches(
    rapid: Mapping[str, object],
    trusted: Mapping[str, object],
    fields: Sequence[str],
) -> list[dict[str, object]]:
    return _nothing_to_compare(trusted, fields) or [
        {"field": field, "rapid": rapid.get(field), "trusted": trusted.get(field)}
        for field in fields
        if rapid.get(field) != trusted.get(field)
    ]


def _nothing_to_compare(trusted: Mapping[str, object], fields: Sequence[str]) -> list[dict[str, object]]:
    """One mismatch when the trusted payload has none of the fields: two empty payloads do not agree on anything."""
    if any(trusted.get(field) not in (None, "", [], {}) for field in fields):
        return []
    return [{"field": "*", "rapid": None, "trusted": None, "reason": "trusted-payload-has-no-compared-field"}]


def canonical_mismatches(
    rapid: Mapping[str, object],
    trusted: Mapping[str, object],
    fields: Sequence[str],
) -> list[dict[str, object]]:
    """Fields whose values differ once lists are order-free and mappings are canonical JSON; tuples compare as they are."""
    mismatches = _nothing_to_compare(trusted, fields)
    for field in fields:
        rapid_value = _canonical_value(rapid.get(field))
        trusted_value = _canonical_value(trusted.get(field))
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    return mismatches


def _canonical_value(value: object) -> object:
    if isinstance(value, list):
        return sorted(json.dumps(item, ensure_ascii=False, sort_keys=True, default=str) for item in value)
    if isinstance(value, Mapping):
        return json.dumps(dict(value), ensure_ascii=False, sort_keys=True, default=str)
    return value
