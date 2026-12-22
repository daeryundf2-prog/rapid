"""ESE table field comparison."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .field_aliases import ESE_FIELD_ALIASES
from .field_diff import compare_ntfs_field_indexes
from .limits import MAX_ESE_FIELD_DIFF_ROWS
from .normalize import (
    first_value,
    normalize_ese_identifier,
    normalize_field_value,
    normalize_hash_value,
    normalize_key,
    normalize_ntfs_deleted,
    normalize_ntfs_path,
    ntfs_int_value,
)


def ese_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_ESE_FIELD_DIFF_ROWS]:
        keys = ese_key_variants(row)
        if not keys:
            continue
        fields = ese_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def ese_key_variants(row: Mapping[str, object]) -> list[str]:
    family = infer_ese_family(row)
    if not family:
        return []
    table_name = normalize_ese_identifier(first_value(row, ESE_FIELD_ALIASES["table_name"]))
    row_id = ntfs_int_value(row, ESE_FIELD_ALIASES["row_id"])
    page_number = ntfs_int_value(row, ESE_FIELD_ALIASES["page_number"])
    source_offset = ntfs_int_value(row, ESE_FIELD_ALIASES["source_offset"])
    item_path = normalize_ntfs_path(str(first_value(row, ESE_FIELD_ALIASES["item_path"]) or ""))
    keys: list[str] = []
    if table_name and row_id:
        keys.append(normalize_key(f"ese-row:{family}:{table_name}:{row_id}"))
    if table_name and item_path:
        keys.append(normalize_key(f"ese-item:{family}:{table_name}:{item_path}"))
    if page_number and source_offset:
        keys.append(normalize_key(f"ese-page:{family}:{page_number}:{source_offset}"))
    if page_number and item_path:
        keys.append(normalize_key(f"ese-page-item:{family}:{page_number}:{item_path}"))
    return list(dict.fromkeys(keys))


def ese_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    family = infer_ese_family(row)
    if not family:
        return {}
    fields: dict[str, str] = {"ese_family": family}
    for canonical, aliases in ESE_FIELD_ALIASES.items():
        if canonical == "ese_family":
            value = family
        elif canonical in {"row_id", "page_number", "source_offset", "bytes_sent", "bytes_received"}:
            value = ntfs_int_value(row, aliases)
        elif canonical == "table_name":
            value = normalize_ese_identifier(first_value(row, aliases))
        elif canonical == "item_path":
            value = normalize_ntfs_path(str(first_value(row, aliases) or ""))
        elif canonical == "deleted_state":
            value = normalize_ntfs_deleted(first_value(row, aliases))
        elif canonical == "content_hash":
            value = normalize_hash_value(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def infer_ese_family(row: Mapping[str, object]) -> str:
    explicit = first_value(row, ESE_FIELD_ALIASES["ese_family"])
    explicit_text = normalize_field_value(explicit) if explicit is not None else ""
    haystack = " ".join(
        str(value)
        for key, value in row.items()
        if key.lower().endswith(
            (
                "artifact_type",
                "parser",
                "source_path",
                "path",
                "source_format",
                "table_name",
                "tablename",
            )
        )
    ).lower()
    combined = f"{explicit_text} {haystack}"
    if any(marker in combined for marker in ("srum", "srudb", "sru/")):
        return "srum"
    if any(marker in combined for marker in ("windows.edb", "windows-search", "windows search", "systemindex")):
        return "windows-edb"
    if explicit_text in {"srum", "windows-edb", "windows-search"}:
        return "windows-edb" if explicit_text == "windows-search" else explicit_text
    return ""


def compare_ese_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="ese_field_index",
        mode="ese-srum-windows-edb-field-diff",
        key_name="ese_key",
        row_limit=MAX_ESE_FIELD_DIFF_ROWS,
    )
