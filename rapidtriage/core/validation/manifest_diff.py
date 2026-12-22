"""Trusted-diff comparison of indexed validation manifests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence


def trusted_diff_passed(trusted_diff: Mapping[str, object] | None) -> bool:
    return bool(trusted_diff) and trusted_diff.get("status") == "pass"


def compare_indexed_manifests(
    rapid_index: Mapping[str, Mapping[str, object]],
    trusted_index: Mapping[str, Mapping[str, object]],
    *,
    fields: Sequence[str],
) -> list[dict[str, object]]:
    mismatches: list[dict[str, object]] = []
    if not trusted_index:
        mismatches.append({"id": "*", "field": "row", "rapid": None, "trusted": None, "reason": "trusted-manifest-has-no-row"})
    for key, trusted_row in sorted(trusted_index.items()):
        rapid_row = rapid_index.get(key)
        if rapid_row is None:
            mismatches.append({"id": key, "field": "row", "rapid": None, "trusted": "present"})
            continue
        for field in fields:
            rapid_value = normalize_manifest_value(rapid_row.get(field))
            trusted_value = normalize_manifest_value(trusted_row.get(field))
            if rapid_value != trusted_value:
                mismatches.append({"id": key, "field": field, "rapid": rapid_value, "trusted": trusted_value})
    for key in sorted(set(rapid_index) - set(trusted_index)):
        mismatches.append({"id": key, "field": "row", "rapid": "present", "trusted": None})
    return mismatches


def normalize_manifest_value(value: object) -> object:
    if isinstance(value, list):
        return sorted(str(item) for item in value)
    if isinstance(value, tuple):
        return sorted(str(item) for item in value)
    return value
