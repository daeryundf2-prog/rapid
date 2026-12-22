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


def compare_trusted_rows(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
    recognized_tools: Collection[str],
    mode: str,
    key_label: str,
    failed_decision: str,
    blockers: Sequence[str],
    identity: Collection[str],
    gap_id: str | None = None,
    every_field: bool = False,
) -> dict[str, object]:
    """The comparison result of two indexes ``{row key: {field: text}}``, blank text for a value a side does not have.

    ``pass`` needs a recognised tool, the same rows on both sides, no different value and, in every row, at least one
    field that both sides state besides ``identity``: the fields that only say which record the rows are about and pair
    them, so their being equal confirms no value. A row reports its first difference, or all of them with ``every_field``.
    """
    recognized = _tool_name(trusted_tool) in {_tool_name(item) for item in recognized_tools}
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    different_rows = 0
    uncompared: list[str] = []
    coverage: dict[str, dict[str, int]] = {}
    for key in common:
        compared = False
        different: list[dict[str, object]] = []
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if not rapid_value or not trusted_value:
                outcome = "blank-in-trusted" if rapid_value else "blank-in-rapid" if trusted_value else "blank-in-both"
            else:
                compared |= field not in identity
                outcome = "equal" if rapid_value == trusted_value else "different"
            counts = coverage.setdefault(field, {})
            counts[outcome] = counts.get(outcome, 0) + 1
            if outcome == "different":
                different.append({key_label: key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
        mismatches.extend(different if every_field else different[:1])
        if different:
            different_rows += 1
        elif not compared:
            uncompared.append(key)
    passed = recognized and bool(common) and not (missing or extra or mismatches or uncompared)
    return {
        "mode": mode,
        **({"gap_id": gap_id} if gap_id else {}),
        "status": "pass" if passed else "diffs-present",
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - different_rows - len(uncompared),
        "mismatch_count": len(mismatches),
        "uncompared_count": len(uncompared),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "field_comparison_counts": coverage,
        "mismatches": mismatches[:25],
        "uncompared_sample": uncompared[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": passed,
        "reportability_decision": {
            "decision": "trusted-diff-passed" if passed else failed_decision,
            "blockers": [] if passed else list(blockers),
        },
    }


def _tool_name(name: str) -> str:
    return name.replace(" ", "").lower()
