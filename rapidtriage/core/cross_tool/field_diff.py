"""Field-by-field comparison of two indexed record sets."""

from __future__ import annotations

from collections.abc import Mapping

from .limits import MAX_FIELD_MISMATCH_SAMPLES


def compare_ntfs_field_indexes(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
    *,
    index_key: str,
    mode: str,
    key_name: str,
    row_limit: int,
) -> dict[str, object]:
    rapid_index = rapid_dataset.get(index_key) if isinstance(rapid_dataset.get(index_key), Mapping) else {}
    reference_index = reference_dataset.get(index_key) if isinstance(reference_dataset.get(index_key), Mapping) else {}
    common_key_variants = sorted(set(rapid_index) & set(reference_index))
    common_keys: list[str] = []
    seen_identity: set[str] = set()
    for key in common_key_variants:
        rapid_fields = rapid_index.get(key) if isinstance(rapid_index.get(key), Mapping) else {}
        reference_fields = reference_index.get(key) if isinstance(reference_index.get(key), Mapping) else {}
        identity = str(
            rapid_fields.get("record_number")
            or reference_fields.get("record_number")
            or rapid_fields.get("usn")
            or reference_fields.get("usn")
            or rapid_fields.get("record_cursor")
            or reference_fields.get("record_cursor")
            or rapid_fields.get("row_id")
            or reference_fields.get("row_id")
            or rapid_fields.get("source_offset")
            or reference_fields.get("source_offset")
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
    for key in common_keys[:row_limit]:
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
                            key_name: key,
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
                            key_name: key,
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
            for key in common_keys[:row_limit]
            for row in (rapid_index.get(key), reference_index.get(key))
            if isinstance(row, Mapping)
            for field in row
        }
    )[:500]
    return {
        "mode": mode,
        "rapid_indexed_count": len(rapid_index),
        "reference_indexed_count": len(reference_index),
        "common_record_count": len(common_keys),
        "common_key_variant_count": len(common_key_variants),
        "compared_field_count": compared_field_count,
        "field_match_count": match_count,
        "mismatch_count": mismatch_count,
        "missing_common_field_count": missing_common_field_count,
        "field_match_ratio": field_match_ratio,
        "compared_canonical_fields": compared_fields,
        "mismatch_samples": mismatch_samples,
        "truncated": len(common_keys) > row_limit,
    }
