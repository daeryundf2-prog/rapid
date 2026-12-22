"""Browser storage and timeline field comparison."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .field_aliases import BROWSER_STORAGE_FIELD_ALIASES, BROWSER_TIMELINE_FIELD_ALIASES
from .field_diff import compare_ntfs_field_indexes
from .limits import MAX_BROWSER_FIELD_DIFF_ROWS
from .normalize import (
    first_value,
    normalize_boolish,
    normalize_field_value,
    normalize_key,
    normalize_ntfs_list,
    normalize_windows_identity,
    ntfs_int_value,
    ntfs_path_value,
)


def browser_storage_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_BROWSER_FIELD_DIFF_ROWS]:
        keys = browser_storage_key_variants(row)
        if not keys:
            continue
        fields = browser_storage_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def browser_storage_key_variants(row: Mapping[str, object]) -> list[str]:
    storage_type = normalize_windows_identity(first_value(row, BROWSER_STORAGE_FIELD_ALIASES["storage_type"]))
    browser = normalize_windows_identity(first_value(row, BROWSER_STORAGE_FIELD_ALIASES["browser"]))
    profile = normalize_windows_identity(first_value(row, BROWSER_STORAGE_FIELD_ALIASES["profile"]))
    storage_name = normalize_windows_identity(first_value(row, BROWSER_STORAGE_FIELD_ALIASES["storage_name"]))
    relative_path = ntfs_path_value(row, BROWSER_STORAGE_FIELD_ALIASES["relative_path"])
    keys: list[str] = []
    if storage_type and browser and profile and storage_name:
        keys.append(normalize_key(f"browser-storage:{browser}:{profile}:{storage_type}:{storage_name}"))
    if storage_type and browser and profile and relative_path:
        keys.append(normalize_key(f"browser-storage:{browser}:{profile}:{storage_type}:{relative_path}"))
    if storage_type and relative_path:
        keys.append(normalize_key(f"browser-storage:{storage_type}:path:{relative_path}"))
    return list(dict.fromkeys(keys))


def browser_storage_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    if not browser_storage_key_variants(row):
        return {}
    fields: dict[str, str] = {}
    for canonical, aliases in BROWSER_STORAGE_FIELD_ALIASES.items():
        if canonical in {"relative_path", "storage_name"}:
            value = ntfs_path_value(row, aliases)
        elif canonical in {"file_count", "total_bytes"}:
            value = ntfs_int_value(row, aliases)
        elif canonical in {"is_file", "sensitive", "inventory_truncated"}:
            value = normalize_boolish(first_value(row, aliases))
        elif canonical == "sample_hashes":
            value = normalize_ntfs_list(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def browser_timeline_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_BROWSER_FIELD_DIFF_ROWS]:
        keys = browser_timeline_key_variants(row)
        if not keys:
            continue
        fields = browser_timeline_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def browser_timeline_key_variants(row: Mapping[str, object]) -> list[str]:
    browser = normalize_windows_identity(first_value(row, BROWSER_TIMELINE_FIELD_ALIASES["browser"]))
    profile = normalize_windows_identity(first_value(row, BROWSER_TIMELINE_FIELD_ALIASES["profile"]))
    timeline_type = normalize_windows_identity(first_value(row, BROWSER_TIMELINE_FIELD_ALIASES["timeline_type"]))
    timestamp = normalize_field_value(first_value(row, BROWSER_TIMELINE_FIELD_ALIASES["timestamp"]) or "")
    url = normalize_field_value(first_value(row, BROWSER_TIMELINE_FIELD_ALIASES["url"]) or "")
    target_path = ntfs_path_value(row, BROWSER_TIMELINE_FIELD_ALIASES["target_path"])
    source_index = ntfs_int_value(row, BROWSER_TIMELINE_FIELD_ALIASES["source_index"])
    keys: list[str] = []
    if browser and profile and timeline_type and timestamp and url:
        keys.append(normalize_key(f"browser-timeline:{browser}:{profile}:{timeline_type}:{timestamp}:{url}"))
    if timeline_type and timestamp and url:
        keys.append(normalize_key(f"browser-timeline:{timeline_type}:{timestamp}:{url}"))
    if timeline_type and timestamp and target_path:
        keys.append(normalize_key(f"browser-timeline:{timeline_type}:{timestamp}:{target_path}"))
    if browser and profile and timeline_type and source_index:
        keys.append(normalize_key(f"browser-timeline:{browser}:{profile}:{timeline_type}:row:{source_index}"))
    return list(dict.fromkeys(keys))


def browser_timeline_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    if not browser_timeline_key_variants(row):
        return {}
    fields: dict[str, str] = {}
    for canonical, aliases in BROWSER_TIMELINE_FIELD_ALIASES.items():
        if canonical == "target_path":
            value = ntfs_path_value(row, aliases)
        elif canonical in {"visit_count", "typed_count", "total_bytes", "state", "source_index"}:
            value = ntfs_int_value(row, aliases)
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def compare_browser_storage_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="browser_storage_field_index",
        mode="browser-cache-session-extension-sync-storage-field-diff",
        key_name="browser_storage_key",
        row_limit=MAX_BROWSER_FIELD_DIFF_ROWS,
    )


def compare_browser_timeline_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="browser_timeline_field_index",
        mode="browser-unified-timeline-field-diff",
        key_name="browser_timeline_key",
        row_limit=MAX_BROWSER_FIELD_DIFF_ROWS,
    )
