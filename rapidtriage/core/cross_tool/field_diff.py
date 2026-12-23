"""Field indexes of keyed rows and the field-by-field comparison of two of them."""

from __future__ import annotations

import itertools
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence

from .limits import MAX_FIELD_MISMATCH_SAMPLES


class FieldIndex(dict[str, dict[str, str]]):
    """Key variant to the fields of the first row that has it; ``rows`` keeps every row of a key.

    ``rows`` holds ``(position of the key among the row's variants, fields)``; one fields object is one row.
    ``truncated`` says that the dataset has rows after the last indexed one.
    """

    def __init__(self) -> None:
        super().__init__()
        self.rows: dict[str, list[tuple[int, dict[str, str]]]] = {}
        self.truncated = False


def build_field_index(
    rows: Sequence[Mapping[str, object]],
    *,
    limit: int,
    key_variants: Callable[[Mapping[str, object]], list[str]],
    normalized_fields: Callable[[Mapping[str, object]], dict[str, str]],
    signal: Callable[[Mapping[str, object]], bool] | None = None,
) -> FieldIndex:
    """Map every key variant of the first ``limit`` rows to that row's normalized fields; the first row wins."""
    index = FieldIndex()
    for row in rows[:limit]:
        if signal is not None and not signal(row):
            continue
        keys = key_variants(row)
        if not keys:
            continue
        fields = normalized_fields(row)
        if fields:
            for position, key in enumerate(keys):
                index.setdefault(key, fields)
                index.rows.setdefault(key, []).append((position, fields))
    index.truncated = len(rows) > limit
    return index


def field_indexes(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
    index_key: str,
) -> tuple[FieldIndex, FieldIndex]:
    rapid_index = rapid_dataset.get(index_key)
    reference_index = reference_dataset.get(index_key)
    return (
        rapid_index if isinstance(rapid_index, FieldIndex) else FieldIndex(),
        reference_index if isinstance(reference_index, FieldIndex) else FieldIndex(),
    )


RecordPair = tuple[str, Mapping[str, str], Mapping[str, str]]


def common_record_pairs(
    rapid_index: FieldIndex,
    reference_index: FieldIndex,
    identity_fields: Sequence[str],
) -> tuple[list[str], list[RecordPair]]:
    """Return all shared key variants and one ``(key, rapid fields, reference fields)`` per shared record.

    Rows that are equal in every field are joined first, then the two rows of a key that names one row on each side. A
    key that several rows share (a record number used by two channels, a registry key with many values) joins only rows
    that are still alone: rows that agree in the common fields, then rows with the same ``identity_fields``, then, in
    row order, rows whose filled identity fields do not contradict each other.
    """
    shared = sorted(set(rapid_index.rows) & set(reference_index.rows))
    pairs: list[RecordPair] = []
    joined: set[tuple[int, int]] = set()
    used: set[int] = set()

    def join(key: str, rapid_fields: Mapping[str, str], reference_fields: Mapping[str, str]) -> None:
        pair = (id(rapid_fields), id(reference_fields))
        if pair not in joined:
            joined.add(pair)
            used.update(pair)
            pairs.append((key, rapid_fields, reference_fields))

    by_strength = sorted(shared, key=lambda item: (rapid_index.rows[item][0][0], item))
    contents = {
        id(fields): frozenset(fields.items()) for index in (rapid_index, reference_index) for key in shared for _, fields in index.rows[key]
    }
    for key in by_strength:
        equal: dict[frozenset[tuple[str, str]], deque[dict[str, str]]] = {}
        for _, fields in reference_index.rows[key]:
            if id(fields) not in used:
                equal.setdefault(contents[id(fields)], deque()).append(fields)
        for _, fields in rapid_index.rows[key]:
            if id(fields) not in used and equal.get(contents[id(fields)]):
                join(key, fields, equal[contents[id(fields)]].popleft())
    ambiguous: list[str] = []
    for key in by_strength:
        rapid_rows, reference_rows = rapid_index.rows[key], reference_index.rows[key]
        if len(rapid_rows) == 1 and len(reference_rows) == 1:
            join(key, rapid_rows[0][1], reference_rows[0][1])
        else:
            ambiguous.append(key)
    for key in ambiguous:
        rapid_left = [fields for _, fields in rapid_index.rows[key] if id(fields) not in used]
        reference_left = [fields for _, fields in reference_index.rows[key] if id(fields) not in used]
        for rapid_fields, reference_fields in _join_rows_of_one_key(rapid_left, reference_left, identity_fields):
            join(key, rapid_fields, reference_fields)
    if shared and not pairs:
        # WHY: rows that share a key must never leave the evidence comparison without any field compared.
        join(shared[0], rapid_index[shared[0]], reference_index[shared[0]])
    pairs.sort(key=lambda pair: pair[0])
    return shared, pairs


def _join_rows_of_one_key(
    rapid_rows: list[dict[str, str]],
    reference_rows: list[dict[str, str]],
    identity_fields: Sequence[str],
) -> list[tuple[dict[str, str], dict[str, str]]]:
    if not rapid_rows or not reference_rows:
        return []
    both = sorted(set().union(*rapid_rows) & set().union(*reference_rows))
    identity = [field for field in identity_fields if field in both]
    found: list[tuple[dict[str, str], dict[str, str]]] = []
    for names in (both, identity):
        waiting: dict[tuple[str, ...], deque[dict[str, str]]] = {}
        for fields in reference_rows:
            waiting.setdefault(tuple(fields.get(name, "") for name in names), deque()).append(fields)
        rapid_left = []
        for fields in rapid_rows:
            values = tuple(fields.get(name, "") for name in names)
            if waiting.get(values) and (names is both or any(values)):
                found.append((fields, waiting[values].popleft()))
            else:
                rapid_left.append(fields)
        taken = {id(fields) for _, fields in found}
        rapid_rows, reference_rows = rapid_left, [fields for fields in reference_rows if id(fields) not in taken]

    by_value: dict[tuple[str, str], list[dict[str, str]]] = {}
    by_filled: dict[frozenset[str], deque[dict[str, str]]] = {}
    for fields in reference_rows:
        filled = [name for name in identity if fields.get(name)]
        by_filled.setdefault(frozenset(filled), deque()).append(fields)
        for name in filled:
            by_value.setdefault((name, fields[name]), []).append(fields)
    taken = set()
    for fields in rapid_rows:
        filled = [name for name in identity if fields.get(name)]
        same_value = (row for name in filled for row in by_value.get((name, fields[name]), ()))
        nothing_shared = (row for names, rows in by_filled.items() if names.isdisjoint(filled) for row in _untaken(rows, taken))
        for partner in itertools.chain(same_value, nothing_shared):
            if id(partner) not in taken and all(partner.get(name, fields[name]) == fields[name] for name in filled):
                taken.add(id(partner))
                found.append((fields, partner))
                break
    return found


def _untaken(rows: deque[dict[str, str]], taken: set[int]) -> Iterator[dict[str, str]]:
    while rows and id(rows[0]) in taken:
        rows.popleft()
    if rows:
        yield rows[0]


def diff_common_fields(
    pairs: Sequence[RecordPair],
    *,
    key_name: str,
    row_limit: int,
    index_truncated: bool,
) -> dict[str, object]:
    """Compare the fields of the first ``row_limit`` shared records."""
    compared_field_count = 0
    mismatch_count = 0
    missing_common_field_count = 0
    mismatch_samples: list[dict[str, object]] = []
    compared_fields: set[str] = set()
    for key, rapid_fields, reference_fields in pairs[:row_limit]:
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
        "truncated": len(pairs) > row_limit or (index_truncated and bool(pairs)),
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
    common_key_variants, pairs = common_record_pairs(
        rapid_index,
        reference_index,
        (
            "record_number", "usn", "record_cursor", "row_id", "source_offset", "source_record_id", "message_id",
            "file_id", "group_name", "privilege_name",
        ),
    )
    return {
        "mode": mode,
        "rapid_indexed_count": len(rapid_index),
        "reference_indexed_count": len(reference_index),
        "common_record_count": len(pairs),
        "common_key_variant_count": len(common_key_variants),
        **diff_common_fields(
            pairs,
            key_name=key_name,
            row_limit=row_limit,
            index_truncated=rapid_index.truncated or reference_index.truncated,
        ),
    }
