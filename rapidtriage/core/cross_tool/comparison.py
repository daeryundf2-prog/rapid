"""Compares one RapidTriage dataset with one reference dataset."""

from __future__ import annotations

from collections.abc import Mapping
from functools import partial

from .event_logs import compare_record_fields
from .field_families import FIELD_FAMILIES, compare_family_fields
from .limits import MAX_ROWS_PER_TOOL
from .registry import compare_registry_fields

# WHY: tuple order is the key order of the written evidence report; True means a field only one tool reports also fails.
FIELD_COMPARISONS = (
    ("record_field_comparison", compare_record_fields, True),
    ("registry_field_comparison", compare_registry_fields, False),
    *(
        (f"{name}_field_comparison", partial(compare_family_fields, name), family.missing_field_fails)
        for name, family in FIELD_FAMILIES.items()
    ),
)


def compare_datasets(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
    *,
    min_overlap: float,
) -> dict[str, object]:
    rapid_keys = set(str(item) for item in rapid_dataset.get("keys", []) if str(item))
    reference_keys = set(str(item) for item in reference_dataset.get("keys", []) if str(item))
    overlap = sorted(rapid_keys & reference_keys)
    missing_in_rapid = sorted(reference_keys - rapid_keys)
    only_in_rapid = sorted(rapid_keys - reference_keys)
    denominator = max(len(reference_keys), 1)
    overlap_ratio = round(len(overlap) / denominator, 4)
    row_count_delta = int(rapid_dataset.get("row_count", 0)) - int(reference_dataset.get("row_count", 0))
    rapid_quality = rapid_dataset.get("key_quality") if isinstance(rapid_dataset.get("key_quality"), Mapping) else {}
    reference_quality = reference_dataset.get("key_quality") if isinstance(reference_dataset.get("key_quality"), Mapping) else {}
    input_quality_blockers = input_quality_blockers_for_comparison(
        rapid_dataset=rapid_dataset,
        reference_dataset=reference_dataset,
        rapid_quality=rapid_quality,
        reference_quality=reference_quality,
    )
    status = "pass"
    if not overlap or overlap_ratio < min_overlap:
        status = "failed"
    elif abs(row_count_delta) > max(int(reference_dataset.get("row_count", 0)) * 0.25, 10):
        status = "warning"
    field_comparisons: dict[str, dict[str, object]] = {}
    for name, compare_fields, missing_field_fails in FIELD_COMPARISONS:
        comparison = field_comparisons[name] = compare_fields(rapid_dataset, reference_dataset)
        if comparison["mismatch_count"] or (missing_field_fails and comparison["missing_common_field_count"]):
            status = "failed"
    if status == "pass" and any(comparison["truncated"] for comparison in field_comparisons.values()):
        status = "warning"
    if input_quality_blockers:
        status = "failed"
    return {
        "reference_name": reference_dataset.get("name", ""),
        "status": status,
        "rapid_row_count": rapid_dataset.get("row_count", 0),
        "reference_row_count": reference_dataset.get("row_count", 0),
        "row_count_delta": row_count_delta,
        "rapid_key_count": len(rapid_keys),
        "reference_key_count": len(reference_keys),
        "overlap_count": len(overlap),
        "overlap_ratio": overlap_ratio,
        "missing_in_rapid_sample": missing_in_rapid[:50],
        "only_in_rapid_sample": only_in_rapid[:50],
        "input_quality": {
            "rapid_truncated": bool(rapid_dataset.get("truncated")),
            "reference_truncated": bool(reference_dataset.get("truncated")),
            "rapid_row_cap": int(rapid_dataset.get("row_cap") or MAX_ROWS_PER_TOOL),
            "reference_row_cap": int(reference_dataset.get("row_cap") or MAX_ROWS_PER_TOOL),
            "rapid_duplicate_key_count": int(rapid_quality.get("duplicate_key_count") or 0),
            "reference_duplicate_key_count": int(reference_quality.get("duplicate_key_count") or 0),
            "rapid_unkeyed_row_count": int(rapid_quality.get("unkeyed_row_count") or 0),
            "reference_unkeyed_row_count": int(reference_quality.get("unkeyed_row_count") or 0),
            "rapid_duplicate_key_samples": rapid_quality.get("duplicate_key_samples", [])[:10]
            if isinstance(rapid_quality.get("duplicate_key_samples"), list)
            else [],
            "reference_duplicate_key_samples": reference_quality.get("duplicate_key_samples", [])[:10]
            if isinstance(reference_quality.get("duplicate_key_samples"), list)
            else [],
            "blockers": input_quality_blockers,
        },
        **field_comparisons,
        "release_gate": "review-required" if status != "pass" else "comparison-passed",
    }


def input_quality_blockers_for_comparison(
    *,
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
    rapid_quality: Mapping[str, object],
    reference_quality: Mapping[str, object],
) -> list[str]:
    blockers: list[str] = []
    if not rapid_dataset.get("row_count"):
        blockers.append("rapid-output-no-rows")
    if not reference_dataset.get("row_count"):
        blockers.append("reference-output-no-rows")
    if bool(rapid_dataset.get("truncated")):
        blockers.append("rapid-output-row-cap-truncated")
    if bool(reference_dataset.get("truncated")):
        blockers.append("reference-output-row-cap-truncated")
    if int(rapid_quality.get("duplicate_key_count") or 0) > 0:
        blockers.append("rapid-output-duplicate-record-keys")
    if int(reference_quality.get("duplicate_key_count") or 0) > 0:
        blockers.append("reference-output-duplicate-record-keys")
    if int(rapid_quality.get("unkeyed_row_count") or 0) > 0:
        blockers.append("rapid-output-unkeyed-rows")
    if int(reference_quality.get("unkeyed_row_count") or 0) > 0:
        blockers.append("reference-output-unkeyed-rows")
    return blockers


def comparison_has_input_quality_blockers(comparison: Mapping[str, object]) -> bool:
    input_quality = comparison.get("input_quality") if isinstance(comparison.get("input_quality"), Mapping) else {}
    blockers = input_quality.get("blockers")
    return isinstance(blockers, list) and bool(blockers)
