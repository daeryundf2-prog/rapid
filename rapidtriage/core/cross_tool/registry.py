"""Registry value keys, field normalization and comparison."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence

from .field_aliases import REGISTRY_FIELD_ALIASES
from .limits import MAX_FIELD_MISMATCH_SAMPLES, MAX_REGISTRY_FIELD_DIFF_ROWS
from .normalize import (
    first_value,
    normalize_field_value,
    normalize_key,
    normalize_registry_numeric_string,
    registry_path_value,
)


def registry_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_REGISTRY_FIELD_DIFF_ROWS]:
        registry_keys = registry_key_variants(row)
        if not registry_keys:
            continue
        fields = registry_normalized_fields(row)
        if fields:
            for key in registry_keys:
                index.setdefault(key, fields)
    return index


def registry_key_variants(row: Mapping[str, object]) -> list[str]:
    key_path = registry_path_value(row, REGISTRY_FIELD_ALIASES["key_path"])
    value_name = first_value(row, REGISTRY_FIELD_ALIASES["value_name"])
    cell_offset = first_value(row, REGISTRY_FIELD_ALIASES["cell_offset"])
    parent_path = registry_path_value(row, REGISTRY_FIELD_ALIASES["parent_key_path"])
    keys: list[str] = []
    if key_path:
        keys.append(normalize_key(f"registry-key:{key_path}"))
        if value_name is not None and str(value_name).strip():
            keys.insert(0, normalize_key(f"registry-value:{key_path}:{value_name}"))
    if cell_offset is not None and str(cell_offset).strip():
        normalized_offset = normalize_registry_numeric_string(str(cell_offset))
        keys.insert(0, normalize_key(f"registry-cell:{normalized_offset}"))
        if parent_path and value_name is not None and str(value_name).strip():
            keys.append(normalize_key(f"registry-value:{parent_path}:{value_name}"))
    return list(dict.fromkeys(keys))


def registry_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for canonical, aliases in REGISTRY_FIELD_ALIASES.items():
        if canonical in {"key_path", "parent_key_path"}:
            value = registry_path_value(row, aliases)
        elif canonical == "cell_offset":
            raw = first_value(row, aliases)
            value = normalize_registry_numeric_string(str(raw)) if raw is not None else ""
        elif canonical == "value_data":
            raw = first_value(row, aliases)
            value = registry_value_data_digest(raw) if raw is not None and str(raw).strip() else ""
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def registry_value_data_digest(value: object) -> str:
    return hashlib.sha256(normalize_field_value(value).encode("utf-8", errors="replace")).hexdigest()


def compare_registry_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    rapid_index = rapid_dataset.get("registry_field_index") if isinstance(rapid_dataset.get("registry_field_index"), Mapping) else {}
    reference_index = (
        reference_dataset.get("registry_field_index")
        if isinstance(reference_dataset.get("registry_field_index"), Mapping)
        else {}
    )
    common_key_variants = sorted(set(rapid_index) & set(reference_index))
    common_keys: list[str] = []
    seen_identity: set[str] = set()
    for key in common_key_variants:
        rapid_fields = rapid_index.get(key) if isinstance(rapid_index.get(key), Mapping) else {}
        reference_fields = reference_index.get(key) if isinstance(reference_index.get(key), Mapping) else {}
        identity = str(
            rapid_fields.get("cell_offset")
            or reference_fields.get("cell_offset")
            or rapid_fields.get("key_path")
            or reference_fields.get("key_path")
            or key
        )
        if identity in seen_identity:
            continue
        seen_identity.add(identity)
        common_keys.append(key)

    compared_field_count = 0
    mismatch_count = 0
    missing_common_field_count = 0
    mismatch_samples: list[dict[str, object]] = []
    for key in common_keys[:MAX_REGISTRY_FIELD_DIFF_ROWS]:
        rapid_fields = rapid_index.get(key) if isinstance(rapid_index.get(key), Mapping) else {}
        reference_fields = reference_index.get(key) if isinstance(reference_index.get(key), Mapping) else {}
        field_names = sorted(set(rapid_fields) | set(reference_fields))
        for field_name in field_names:
            rapid_value = str(rapid_fields.get(field_name) or "")
            reference_value = str(reference_fields.get(field_name) or "")
            if not rapid_value or not reference_value:
                missing_common_field_count += 1
                if len(mismatch_samples) < MAX_FIELD_MISMATCH_SAMPLES:
                    mismatch_samples.append(
                        {
                            "registry_key": key,
                            "field": field_name,
                            "rapid_value": rapid_value,
                            "reference_value": reference_value,
                            "status": "missing-field",
                        }
                    )
                continue
            compared_field_count += 1
            if rapid_value != reference_value:
                mismatch_count += 1
                if len(mismatch_samples) < MAX_FIELD_MISMATCH_SAMPLES:
                    mismatch_samples.append(
                        {
                            "registry_key": key,
                            "field": field_name,
                            "rapid_value": rapid_value,
                            "reference_value": reference_value,
                            "status": "mismatch",
                        }
                    )
    match_count = max(compared_field_count - mismatch_count, 0)
    field_match_ratio = round(match_count / compared_field_count, 4) if compared_field_count else 0.0
    compared_fields = sorted(
        {
            field
            for key in common_keys[:MAX_REGISTRY_FIELD_DIFF_ROWS]
            for row in (rapid_index.get(key), reference_index.get(key))
            if isinstance(row, Mapping)
            for field in row
        }
    )[:500]
    return {
        "mode": "registry-key-value-deleted-cell-field-diff",
        "rapid_indexed_registry_count": len(rapid_index),
        "reference_indexed_registry_count": len(reference_index),
        "common_registry_count": len(common_keys),
        "common_registry_key_variant_count": len(common_key_variants),
        "compared_field_count": compared_field_count,
        "field_match_count": match_count,
        "mismatch_count": mismatch_count,
        "missing_common_field_count": missing_common_field_count,
        "field_match_ratio": field_match_ratio,
        "compared_canonical_fields": compared_fields,
        "mismatch_samples": mismatch_samples,
        "truncated": len(common_keys) > MAX_REGISTRY_FIELD_DIFF_ROWS,
    }
