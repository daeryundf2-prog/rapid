"""Registry value keys, field normalization and comparison."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence

from .field_aliases import REGISTRY_FIELD_ALIASES
from .field_diff import (
    build_field_index,
    common_record_keys,
    diff_common_fields,
    field_indexes,
)
from .limits import MAX_REGISTRY_FIELD_DIFF_ROWS
from .normalize import (
    first_value,
    normalize_field_value,
    normalize_key,
    normalize_registry_numeric_string,
    registry_path_value,
)


def registry_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    return build_field_index(
        rows,
        limit=MAX_REGISTRY_FIELD_DIFF_ROWS,
        key_variants=registry_key_variants,
        normalized_fields=registry_normalized_fields,
    )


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
    rapid_index, reference_index = field_indexes(rapid_dataset, reference_dataset, "registry_field_index")
    common_key_variants, common_keys = common_record_keys(rapid_index, reference_index, ("cell_offset", "key_path"))
    return {
        "mode": "registry-key-value-deleted-cell-field-diff",
        "rapid_indexed_registry_count": len(rapid_index),
        "reference_indexed_registry_count": len(reference_index),
        "common_registry_count": len(common_keys),
        "common_registry_key_variant_count": len(common_key_variants),
        **diff_common_fields(
            rapid_index,
            reference_index,
            common_keys,
            key_name="registry_key",
            row_limit=MAX_REGISTRY_FIELD_DIFF_ROWS,
        ),
    }
