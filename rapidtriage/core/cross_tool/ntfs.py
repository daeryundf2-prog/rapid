"""MFT, USN and USN state replay field comparison."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .field_aliases import (
    MFT_FIELD_ALIASES,
    USN_FIELD_ALIASES,
    USN_STATE_REPLAY_FIELD_ALIASES,
)
from .field_diff import compare_ntfs_field_indexes
from .limits import MAX_NTFS_FIELD_DIFF_ROWS, MAX_USN_STATE_REPLAY_FIELD_DIFF_ROWS
from .normalize import (
    first_value,
    normalize_field_value,
    normalize_hash_value,
    normalize_key,
    normalize_ntfs_deleted,
    normalize_ntfs_file_name,
    normalize_ntfs_list,
    ntfs_int_value,
    ntfs_path_value,
)


def mft_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_NTFS_FIELD_DIFF_ROWS]:
        keys = mft_key_variants(row)
        if not keys:
            continue
        fields = mft_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def usn_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_NTFS_FIELD_DIFF_ROWS]:
        keys = usn_key_variants(row)
        if not keys:
            continue
        fields = usn_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def usn_state_replay_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_USN_STATE_REPLAY_FIELD_DIFF_ROWS]:
        keys = usn_state_replay_key_variants(row)
        if not keys:
            continue
        fields = usn_state_replay_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def mft_key_variants(row: Mapping[str, object]) -> list[str]:
    record_number = ntfs_int_value(row, MFT_FIELD_ALIASES["record_number"])
    file_path = ntfs_path_value(row, MFT_FIELD_ALIASES["file_path"])
    record_offset = ntfs_int_value(row, MFT_FIELD_ALIASES["record_offset"])
    if not record_number and not record_offset:
        return []
    keys: list[str] = []
    if record_number and file_path:
        keys.append(normalize_key(f"mft-record:{record_number}:{file_path}"))
    if record_number:
        keys.append(normalize_key(f"mft-record:{record_number}"))
    if record_offset:
        keys.append(normalize_key(f"mft-offset:{record_offset}"))
    return list(dict.fromkeys(keys))


def usn_key_variants(row: Mapping[str, object]) -> list[str]:
    usn = ntfs_int_value(row, USN_FIELD_ALIASES["usn"])
    frn = ntfs_int_value(row, USN_FIELD_ALIASES["file_reference_number"])
    file_name = normalize_ntfs_file_name(first_value(row, USN_FIELD_ALIASES["file_name"]))
    record_cursor = ntfs_int_value(row, USN_FIELD_ALIASES["record_cursor"])
    if not usn and not record_cursor:
        return []
    keys: list[str] = []
    if usn and frn and file_name:
        keys.append(normalize_key(f"usn-record:{usn}:{frn}:{file_name}"))
    if usn and frn:
        keys.append(normalize_key(f"usn-record:{usn}:{frn}"))
    if usn:
        keys.append(normalize_key(f"usn-record:{usn}"))
    if record_cursor and frn:
        keys.append(normalize_key(f"usn-cursor:{record_cursor}:{frn}"))
    return list(dict.fromkeys(keys))


def usn_state_replay_key_variants(row: Mapping[str, object]) -> list[str]:
    transition = normalize_field_value(first_value(row, USN_STATE_REPLAY_FIELD_ALIASES["transition"]) or "")
    usn = ntfs_int_value(row, USN_STATE_REPLAY_FIELD_ALIASES["usn"])
    frn = ntfs_int_value(row, USN_STATE_REPLAY_FIELD_ALIASES["file_reference_number"])
    record_cursor = ntfs_int_value(row, USN_STATE_REPLAY_FIELD_ALIASES["record_cursor"])
    if not transition or (not usn and not record_cursor):
        return []
    keys: list[str] = []
    if usn and frn:
        keys.append(normalize_key(f"usn-state:{usn}:{frn}"))
    if record_cursor and frn:
        keys.append(normalize_key(f"usn-state-cursor:{record_cursor}:{frn}"))
    if usn:
        keys.append(normalize_key(f"usn-state:{usn}"))
    if record_cursor:
        keys.append(normalize_key(f"usn-state-cursor:{record_cursor}"))
    return list(dict.fromkeys(keys))


def mft_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for canonical, aliases in MFT_FIELD_ALIASES.items():
        if canonical in {"record_number", "sequence_number", "parent_reference", "record_offset"}:
            value = ntfs_int_value(row, aliases)
        elif canonical == "file_path":
            value = ntfs_path_value(row, aliases)
        elif canonical == "deleted":
            value = normalize_ntfs_deleted(first_value(row, aliases))
        elif canonical == "attribute_types":
            value = normalize_ntfs_list(first_value(row, aliases))
        elif canonical == "resident_data_sha256":
            value = normalize_hash_value(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def usn_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for canonical, aliases in USN_FIELD_ALIASES.items():
        if canonical in {"usn", "file_reference_number", "parent_reference", "major_version", "record_cursor", "v4_extent_count"}:
            value = ntfs_int_value(row, aliases)
        elif canonical == "file_name":
            value = normalize_ntfs_file_name(first_value(row, aliases))
        elif canonical in {"reason", "source_info", "file_attributes"}:
            value = normalize_ntfs_list(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def usn_state_replay_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for canonical, aliases in USN_STATE_REPLAY_FIELD_ALIASES.items():
        if canonical in {"usn", "file_reference_number", "record_cursor"}:
            value = ntfs_int_value(row, aliases)
        elif canonical in {"previous_path", "new_path"}:
            value = ntfs_path_value(row, aliases)
        elif canonical == "file_name":
            value = normalize_ntfs_file_name(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def compare_mft_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="mft_field_index",
        mode="mft-record-field-diff",
        key_name="mft_key",
        row_limit=MAX_NTFS_FIELD_DIFF_ROWS,
    )


def compare_usn_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="usn_field_index",
        mode="usn-journal-field-diff",
        key_name="usn_key",
        row_limit=MAX_NTFS_FIELD_DIFF_ROWS,
    )


def compare_usn_state_replay_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="usn_state_replay_field_index",
        mode="usn-state-replay-field-diff",
        key_name="usn_state_replay_key",
        row_limit=MAX_USN_STATE_REPLAY_FIELD_DIFF_ROWS,
    )
