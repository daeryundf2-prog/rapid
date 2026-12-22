"""Field indexes of keyed rows and the field-by-field comparison of two of them."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence

from .limits import MAX_FIELD_MISMATCH_SAMPLES


def build_field_index(
    rows: Sequence[Mapping[str, object]],
    *,
    limit: int,
    key_variants: Callable[[Mapping[str, object]], list[str]],
    normalized_fields: Callable[[Mapping[str, object]], dict[str, str]],
    signal: Callable[[Mapping[str, object]], bool] | None = None,
) -> dict[str, dict[str, str]]:
    """Map every key variant of the first ``limit`` rows to that row's normalized fields; the first row wins."""
    index: dict[str, dict[str, str]] = {}
    for row in rows[:limit]:
        if signal is not None and not signal(row):
            continue
        keys = key_variants(row)
        if not keys:
            continue
        fields = normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def field_indexes(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
    index_key: str,
) -> tuple[Mapping[str, object], Mapping[str, object]]:
    rapid_index = rapid_dataset.get(index_key)
    reference_index = reference_dataset.get(index_key)
    return (
        rapid_index if isinstance(rapid_index, Mapping) else {},
        reference_index if isinstance(reference_index, Mapping) else {},
    )


def fields_at(index: Mapping[str, object], key: str) -> Mapping[str, object]:
    fields = index.get(key)
    return fields if isinstance(fields, Mapping) else {}


def common_record_keys(
    rapid_index: Mapping[str, object],
    reference_index: Mapping[str, object],
    identity_fields: Sequence[str],
) -> tuple[list[str], list[str]]:
    """Return all shared key variants and the first variant of each distinct record."""
    common_key_variants = sorted(set(rapid_index) & set(reference_index))
    common_keys: list[str] = []
    seen_identity: set[str] = set()
    for key in common_key_variants:
        rapid_fields = fields_at(rapid_index, key)
        reference_fields = fields_at(reference_index, key)
        identity = str(
            next(
                (
                    value
                    for field in identity_fields
                    if (value := rapid_fields.get(field) or reference_fields.get(field))
                ),
                key,
            )
        )
        if identity in seen_identity:
            continue
        seen_identity.add(identity)
        common_keys.append(key)
    return common_key_variants, common_keys


def diff_common_fields(
    rapid_index: Mapping[str, object],
    reference_index: Mapping[str, object],
    common_keys: Sequence[str],
    *,
    key_name: str,
    row_limit: int,
) -> dict[str, object]:
    """Compare the fields of the first ``row_limit`` shared records."""
    compared_field_count = 0
    mismatch_count = 0
    missing_common_field_count = 0
    mismatch_samples: list[dict[str, object]] = []
    compared_fields: set[str] = set()
    for key in common_keys[:row_limit]:
        rapid_fields = fields_at(rapid_index, key)
        reference_fields = fields_at(reference_index, key)
        field_names = set(rapid_fields) | set(reference_fields)
        compared_fields |= field_names
        for field_name in sorted(field_names):
            rapid_value = str(rapid_fields.get(field_name) or "")
            reference_value = str(reference_fields.get(field_name) or "")
            if not rapid_value or not reference_value:
                missing_common_field_count += 1
                sample_status = "missing-field"
            else:
                compared_field_count += 1
                if rapid_value == reference_value:
                    continue
                mismatch_count += 1
                sample_status = "mismatch"
            if len(mismatch_samples) < MAX_FIELD_MISMATCH_SAMPLES:
                mismatch_samples.append(
                    {
                        key_name: key,
                        "field": field_name,
                        "rapid_value": rapid_value,
                        "reference_value": reference_value,
                        "status": sample_status,
                    }
                )
    match_count = max(compared_field_count - mismatch_count, 0)
    return {
        "compared_field_count": compared_field_count,
        "field_match_count": match_count,
        "mismatch_count": mismatch_count,
        "missing_common_field_count": missing_common_field_count,
        "field_match_ratio": round(match_count / compared_field_count, 4) if compared_field_count else 0.0,
        "compared_canonical_fields": sorted(compared_fields)[:500],
        "mismatch_samples": mismatch_samples,
        "truncated": len(common_keys) > row_limit,
    }


def compare_ntfs_field_indexes(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
    *,
    index_key: str,
    mode: str,
    key_name: str,
    row_limit: int,
) -> dict[str, object]:
    rapid_index, reference_index = field_indexes(rapid_dataset, reference_dataset, index_key)
    common_key_variants, common_keys = common_record_keys(
        rapid_index,
        reference_index,
        ("record_number", "usn", "record_cursor", "row_id", "source_offset"),
    )
    return {
        "mode": mode,
        "rapid_indexed_count": len(rapid_index),
        "reference_indexed_count": len(reference_index),
        "common_record_count": len(common_keys),
        "common_key_variant_count": len(common_key_variants),
        **diff_common_fields(rapid_index, reference_index, common_keys, key_name=key_name, row_limit=row_limit),
    }
