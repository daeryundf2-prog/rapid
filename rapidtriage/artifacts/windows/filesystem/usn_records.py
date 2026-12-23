"""Scan $UsnJrnl bytes into v2, v3 and v4 change records."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from ....core import collection_index
from ..._shared import flag_names, stable_json_sha256
from .constants import (
    NATIVE_SCAN_LIMIT,
    NTFS_FILE_ATTRIBUTE_NAMES,
    USN_RECORD_SCAN_LIMIT,
    USN_V4_EXTENT_PREVIEW_LIMIT,
)
from .values import filetime_to_iso, int_from, split_mft_reference

_USN_NONZERO_BYTE = re.compile(rb"[^\x00]")
USN_LARGE_RECORD_THRESHOLD = 512
USN_PAGE_SIZE = 4096
USN_FILE_OFFSETS = frozenset(
    {
        "record_offset", "record_cursor", "next_record_cursor", "record_end_offset", "scan_start_offset", "scan_end_offset", "scan_stop_offset",
        "last_scanned_offset", "first_record_offset", "last_record_offset", "next_cursor_offset", "resume_start_offset",
    }
)
USN_REASON_FLAGS = {
    0x00000001: "DATA_OVERWRITE",
    0x00000002: "DATA_EXTEND",
    0x00000004: "DATA_TRUNCATION",
    0x00000010: "NAMED_DATA_OVERWRITE",
    0x00000020: "NAMED_DATA_EXTEND",
    0x00000040: "NAMED_DATA_TRUNCATION",
    0x00000100: "FILE_CREATE",
    0x00000200: "FILE_DELETE",
    0x00000400: "EA_CHANGE",
    0x00000800: "SECURITY_CHANGE",
    0x00001000: "RENAME_OLD_NAME",
    0x00002000: "RENAME_NEW_NAME",
    0x00004000: "INDEXABLE_CHANGE",
    0x00008000: "BASIC_INFO_CHANGE",
    0x00010000: "HARD_LINK_CHANGE",
    0x00020000: "COMPRESSION_CHANGE",
    0x00040000: "ENCRYPTION_CHANGE",
    0x00080000: "OBJECT_ID_CHANGE",
    0x00100000: "REPARSE_POINT_CHANGE",
    0x00200000: "STREAM_CHANGE",
    0x00400000: "TRANSACTED_CHANGE",
    0x00800000: "INTEGRITY_CHANGE",
    0x01000000: "DESIRED_STORAGE_CLASS_CHANGE",
    0x80000000: "CLOSE",
}
USN_SOURCE_INFO_FLAGS = {
    0x00000001: "DATA_MANAGEMENT",
    0x00000002: "AUXILIARY_DATA",
    0x00000004: "REPLICATION_MANAGEMENT",
    0x00000008: "CLIENT_REPLICATION_MANAGEMENT",
}
USN_LAYOUT_WARNINGS = frozenset({"record-length-not-8-byte-aligned", "v4-extent-size-too-small", "v4-extents-overrun-record"})
USN_V2_LAYOUT = {
    "minimum_length": 60,
    "file_reference_offset": 8,
    "parent_reference_offset": 16,
    "reference_size": 8,
    "usn_offset": 24,
    "timestamp_offset": 32,
    "reason_offset": 40,
    "source_info_offset": 44,
    "security_id_offset": 48,
    "file_attributes_offset": 52,
    "name_length_offset": 56,
    "name_offset_offset": 58,
}
USN_V3_LAYOUT = {
    "minimum_length": 76,
    "file_reference_offset": 8,
    "parent_reference_offset": 24,
    "reference_size": 16,
    "usn_offset": 40,
    "timestamp_offset": 48,
    "reason_offset": 56,
    "source_info_offset": 60,
    "security_id_offset": 64,
    "file_attributes_offset": 68,
    "name_length_offset": 72,
    "name_offset_offset": 74,
}


def usn_cursor_pagination_profile(record: Mapping[str, object]) -> dict[str, object]:
    cursor = int(record.get("record_cursor", record.get("record_offset", 0)) or 0)
    next_cursor = int(record.get("next_record_cursor", 0) or 0)
    length = int(record.get("record_length", 0) or 0)
    return {
        "profile_version": "usn-cursor-pagination-v1",
        "record_cursor": cursor,
        "next_record_cursor": next_cursor,
        "record_length": length,
        "cursor_progresses": next_cursor > cursor,
        "expected_next_cursor": cursor + length if length else None,
        "cursor_matches_record_length": bool(length and next_cursor == cursor + length),
        "safe_for_cursor_api": next_cursor > cursor and bool(length),
        "commercial_grade_ready": False,
        "blockers": ["usn-large-journal-cursor-determinism-required"],
    }


def usn_scan_cursor_window_profile(scan_metadata: Mapping[str, object]) -> dict[str, object]:
    start_offset = int(scan_metadata.get("scan_start_offset") or 0)
    stop_offset = int(scan_metadata.get("scan_stop_offset") or scan_metadata.get("scan_end_offset") or 0)
    resume_start = scan_metadata.get("resume_start_offset")
    record_limit = int(scan_metadata.get("record_limit") or 0)
    first_offset = scan_metadata.get("first_record_offset")
    last_offset = scan_metadata.get("last_record_offset")
    profile = {
        "profile_version": "usn-scan-cursor-window-v1",
        "scan_start_offset": start_offset,
        "scan_stop_offset": stop_offset,
        "scan_window_bytes": int(scan_metadata.get("scan_window_bytes") or max(stop_offset - start_offset, 0)),
        "max_scan_bytes": scan_metadata.get("max_scan_bytes"),
        "first_record_offset": first_offset,
        "last_record_offset": last_offset,
        "last_scanned_offset": int(scan_metadata.get("last_scanned_offset") or start_offset),
        "next_cursor_offset": scan_metadata.get("next_cursor_offset"),
        "resume_start_offset": resume_start,
        "resume_token": f"usn-offset:{resume_start}" if resume_start not in (None, "") else "",
        "next_cursor_available": bool(scan_metadata.get("next_cursor_available")),
        "record_limit": record_limit,
        "record_limit_reached": bool(scan_metadata.get("record_limit_reached")),
        "partial_record_at_scan_end": bool(scan_metadata.get("partial_record_at_scan_end")),
        "window_boundary_reason": (
            "record-limit"
            if scan_metadata.get("record_limit_reached")
            else "partial-record-at-window-end"
            if scan_metadata.get("partial_record_at_scan_end")
            else "more-bytes-after-window"
            if scan_metadata.get("next_cursor_available")
            else "exhausted"
        ),
        "cursor_resume_safe": bool(scan_metadata.get("next_cursor_available")) and resume_start not in (None, ""),
        "deterministic_resume_contract": {
            "resume_with": "parse_usn_record_scan(blob, start_offset=resume_start_offset, record_limit=N)",
            "ordering": "record_cursor order",
            "overlap_expected": False,
            "stable_key_fields": ["record_cursor", "next_record_cursor", "usn", "file_reference_number", "file_name"],
        },
        "commercial_grade_ready": False,
        "blockers": [
            "usn-million-record-cursor-resume-test-required",
            "usn-real-journal-pagination-proof-required",
            "usn-trusted-parser-window-diff-required",
        ],
    }
    profile["window_hash"] = stable_json_sha256(profile)
    return profile


def scan_usn_journal(path: Path, prefix: bytes, start: int | None = None) -> tuple[bytes, dict[str, object]]:
    """``(bytes read, scan)`` of the first part of a journal that holds data; offsets in the scan are those of the file.

    ``prefix`` is the start of the file; ``start`` is the offset that an earlier call found.
    """
    blob = prefix
    try:
        if start is None:
            start = _journal_data_offset(path, prefix)
        if start:
            with collection_index.open_content(path) as handle:
                handle.seek(start)
                blob = handle.read(NATIVE_SCAN_LIMIT)
    except OSError:
        start = 0
    scan = parse_usn_record_scan(blob)
    for item in (scan, *scan["records"]):
        for name in USN_FILE_OFFSETS & item.keys():
            if item[name] is not None:
                item[name] += start
    for record in scan["records"]:
        for extent in record.get("v4_extents") or []:
            extent["source_offset"] += start
    scan["cursor_window_profile"] = usn_scan_cursor_window_profile(scan)
    return blob, scan


def _journal_data_offset(path: Path, prefix: bytes) -> int:
    """Offset of the first page that is not all zeros."""
    # WHY: Stream format: NTFS frees the start of $J, so an export begins with a hole of up to many GiB before the records.
    if prefix[:USN_PAGE_SIZE].strip(b"\x00") or not prefix:
        return 0
    offset = 0
    with collection_index.open_content(path) as handle:
        while chunk := handle.read(NATIVE_SCAN_LIMIT):
            found = _USN_NONZERO_BYTE.search(chunk)
            if found is not None:
                return (offset + found.start()) // USN_PAGE_SIZE * USN_PAGE_SIZE
            offset += len(chunk)
    return offset


def parse_usn_record_scan(
    blob: bytes,
    *,
    record_limit: int = USN_RECORD_SCAN_LIMIT,
    start_offset: int = 0,
    max_scan_bytes: int | None = None,
) -> dict[str, object]:
    records: list[dict[str, object]] = []
    scan_start_offset = min(max(int(start_offset), 0), len(blob))
    scan_stop_offset = len(blob)
    if max_scan_bytes is not None:
        scan_stop_offset = min(len(blob), scan_start_offset + max(int(max_scan_bytes), 0))
    offset = scan_start_offset
    skipped_bytes = 0
    partial_record_at_scan_end = False
    in_step = True
    while offset + 60 <= scan_stop_offset:
        record = parse_usn_record_at(blob, offset)
        if record is not None and not in_step and not _stands_alone(blob, record):
            # WHY: Record format: inside a damaged record a security ID and the attribute SYSTEM read as the length and version of a
            # v4 record, whose length would hide the intact records behind it.
            record = None
        in_step = record is not None
        if record is None:
            skipped_bytes += 1
            # A 4+ byte zero run cannot contain the start of a record
            # (its little-endian length field would be zero), so sparse
            # regions of $UsnJrnl:$J can be skipped in one regex search.
            if blob[offset] == 0:
                nonzero = _USN_NONZERO_BYTE.search(blob, offset, scan_stop_offset)
                gap_end = nonzero.start() if nonzero is not None else scan_stop_offset
                if gap_end - offset >= 4:
                    skipped_bytes += gap_end - offset - 4
                    offset = gap_end - 3
                    continue
            offset += 1
            continue
        if int(record["next_record_cursor"]) > scan_stop_offset:
            partial_record_at_scan_end = True
            break
        records.append(record)
        offset = int(record["next_record_cursor"])
        if len(records) >= record_limit:
            break
    timestamps = sorted(str(record.get("timestamp")) for record in records if record.get("timestamp"))
    resumable_record_candidate_available = partial_record_at_scan_end or offset + 60 <= len(blob)
    next_cursor_available = bool(records) and resumable_record_candidate_available
    large_record_count = sum(1 for record in records if record.get("record_size_class") == "large")
    first_record_offset = int(records[0]["record_offset"]) if records else None
    scan_metadata = {
        "records": records,
        "scan_start_offset": scan_start_offset,
        "scan_end_offset": len(blob),
        "scan_stop_offset": scan_stop_offset,
        "scan_window_bytes": max(scan_stop_offset - scan_start_offset, 0),
        "max_scan_bytes": max_scan_bytes,
        "last_scanned_offset": offset,
        "first_record_offset": first_record_offset,
        "last_record_offset": records[-1]["record_offset"] if records else None,
        "next_cursor_offset": offset if next_cursor_available else None,
        "resume_start_offset": offset if next_cursor_available else None,
        "next_cursor_available": next_cursor_available,
        "record_limit": record_limit,
        "record_limit_reached": len(records) >= record_limit and resumable_record_candidate_available,
        "partial_record_at_scan_end": partial_record_at_scan_end,
        "skipped_bytes_before_records": (first_record_offset - scan_start_offset)
        if first_record_offset is not None
        else skipped_bytes,
        "skipped_bytes_during_scan": skipped_bytes,
        "trailing_unparsed_bytes": max(len(blob) - offset, 0),
        "trailing_unparsed_window_bytes": max(scan_stop_offset - offset, 0),
        "large_record_count": large_record_count,
        "largest_record_length": max((int(record.get("record_length", 0)) for record in records), default=0),
        "timestamp_range": {
            "earliest": timestamps[0] if timestamps else "",
            "latest": timestamps[-1] if timestamps else "",
        },
    }
    scan_metadata["cursor_window_profile"] = usn_scan_cursor_window_profile(scan_metadata)
    return scan_metadata


def _stands_alone(blob: bytes, record: Mapping[str, object]) -> bool:
    """Whether a record found while searching is a whole record: page padding, another record or the end follows it."""
    if not record["validation_warnings"]:
        return True
    if USN_LAYOUT_WARNINGS.intersection(record["validation_warnings"]):
        return False
    offset = int(record["next_record_cursor"])
    length = int_from(blob, offset, 4)
    return not length or (60 <= length <= 65536 and (offset + 6 > len(blob) or int_from(blob, offset + 4, 2) in {2, 3, 4}))


def parse_usn_record_at(blob: bytes, offset: int) -> dict[str, object] | None:
    length = int_from(blob, offset, 4)
    major = int_from(blob, offset + 4, 2)
    if length < 60 or length > 65536 or offset + length > len(blob) or major not in {2, 3, 4}:
        return None
    record_blob = blob[offset : offset + length]
    if major == 4:
        return parse_usn_v4_record(record_blob, offset)
    layout = USN_V2_LAYOUT if major == 2 else USN_V3_LAYOUT
    if length < layout["minimum_length"]:
        return None
    name_length = int_from(record_blob, layout["name_length_offset"], 2)
    name_offset = int_from(record_blob, layout["name_offset_offset"], 2)
    if name_offset < layout["minimum_length"] or name_length <= 0 or name_offset + name_length > length:
        return None
    filetime_value = int_from(record_blob, layout["timestamp_offset"], 8)
    timestamp = filetime_to_iso(filetime_value)
    reason = int_from(record_blob, layout["reason_offset"], 4)
    source_info = int_from(record_blob, layout["source_info_offset"], 4)
    file_attributes = int_from(record_blob, layout["file_attributes_offset"], 4)
    reason_flag_names = reason_flags(reason)
    unknown_reason_mask = unknown_flag_mask(reason, USN_REASON_FLAGS)
    unknown_source_info_mask = unknown_flag_mask(source_info, USN_SOURCE_INFO_FLAGS)
    unknown_file_attribute_mask = unknown_flag_mask(file_attributes, NTFS_FILE_ATTRIBUTE_NAMES)
    file_name_blob = record_blob[name_offset : name_offset + name_length]
    try:
        file_name = file_name_blob.decode("utf-16le")
        file_name_decode_status = "valid"
    except UnicodeDecodeError:
        file_name = file_name_blob.decode("utf-16le", errors="replace")
        file_name_decode_status = "invalid-utf16"
    validation_warnings = usn_validation_warnings(
        length=length,
        name_length=name_length,
        name_offset=name_offset,
        major=major,
        timestamp=timestamp,
        reason=reason,
        reason_flag_names=reason_flag_names,
        unknown_reason_mask=unknown_reason_mask,
        file_name_decode_status=file_name_decode_status,
    )
    validation_status = "valid" if not validation_warnings else "valid-with-warnings"
    parser_confidence = 0.85 if validation_status == "valid" else 0.7
    file_reference_number = int_from(record_blob, layout["file_reference_offset"], layout["reference_size"])
    parent_file_reference_number = int_from(record_blob, layout["parent_reference_offset"], layout["reference_size"])
    record_end_offset = offset + length
    record_payload_bytes = name_offset + name_length
    return {
        "record_offset": offset,
        "record_cursor": offset,
        "next_record_cursor": record_end_offset,
        "record_end_offset": record_end_offset,
        "record_length": length,
        "record_payload_bytes": record_payload_bytes,
        "record_padding_bytes": max(length - record_payload_bytes, 0),
        "record_size_class": usn_record_size_class(length),
        "major_version": major,
        "minor_version": int_from(record_blob, 6, 2),
        "file_reference_number": file_reference_number,
        "parent_file_reference_number": parent_file_reference_number,
        "file_reference_number_decoded": decode_usn_file_reference(file_reference_number, layout["reference_size"]),
        "parent_file_reference_number_decoded": decode_usn_file_reference(
            parent_file_reference_number, layout["reference_size"]
        ),
        "usn": int_from(record_blob, layout["usn_offset"], 8),
        "timestamp": timestamp,
        "timestamp_filetime": filetime_value,
        "reason": reason_string(reason),
        "reason_raw": reason,
        "reason_flags": reason_flag_names,
        "unknown_reason_mask": unknown_reason_mask,
        "source_info": source_info,
        "source_info_flags": flag_names(source_info, USN_SOURCE_INFO_FLAGS),
        "unknown_source_info_mask": unknown_source_info_mask,
        "security_id": int_from(record_blob, layout["security_id_offset"], 4),
        "file_attributes": file_attributes,
        "file_attribute_names": flag_names(file_attributes, NTFS_FILE_ATTRIBUTE_NAMES),
        "unknown_file_attribute_mask": unknown_file_attribute_mask,
        "file_name_length": name_length,
        "file_name_offset": name_offset,
        "file_name_character_count": len(file_name),
        "file_name_decode_status": file_name_decode_status,
        "file_name": file_name,
        "deleted_hint": "FILE_DELETE" in reason_flag_names,
        "rename_hint": rename_hint(reason_flag_names),
        "validation_status": validation_status,
        "validation_warnings": validation_warnings,
        "validation_checks": {
            "record_length_aligned": length % 8 == 0,
            "record_cursor_progresses": record_end_offset > offset,
            "filename_bounds_valid": name_offset >= layout["minimum_length"] and name_offset + name_length <= length,
            "filename_utf16_valid": file_name_decode_status == "valid",
            "filetime_plausible": bool(timestamp),
            "version_supported": major in {2, 3},
            "known_reason_bits_only": unknown_reason_mask == 0,
            "large_record": length >= USN_LARGE_RECORD_THRESHOLD,
        },
        "parser_confidence": parser_confidence,
    }


def parse_usn_v4_record(record_blob: bytes, offset: int) -> dict[str, object] | None:
    length = int_from(record_blob, 0, 4)
    if length < 64:
        return None
    record_end_offset = offset + length
    reason = int_from(record_blob, 48, 4)
    source_info = int_from(record_blob, 52, 4)
    remaining_extents = int_from(record_blob, 56, 4)
    extent_count = int_from(record_blob, 60, 2)
    extent_size = int_from(record_blob, 62, 2)
    extent_table_offset = 64
    expected_extent_bytes = extent_count * extent_size
    extent_bounds_valid = (
        extent_size >= 16
        and extent_table_offset + expected_extent_bytes <= length
        and extent_count <= USN_V4_EXTENT_PREVIEW_LIMIT
    )
    extents: list[dict[str, object]] = []
    if extent_size >= 16:
        for extent_index in range(min(extent_count, USN_V4_EXTENT_PREVIEW_LIMIT)):
            extent_offset = extent_table_offset + extent_index * extent_size
            if extent_offset + 16 > length:
                break
            extents.append(
                {
                    "extent_index": extent_index,
                    "source_offset": offset + extent_offset,
                    "file_offset": int_from(record_blob, extent_offset, 8),
                    "byte_length": int_from(record_blob, extent_offset + 8, 8),
                }
            )
    reason_flag_names = reason_flags(reason)
    unknown_reason_mask = unknown_flag_mask(reason, USN_REASON_FLAGS)
    unknown_source_info_mask = unknown_flag_mask(source_info, USN_SOURCE_INFO_FLAGS)
    validation_warnings: list[str] = []
    if length % 8:
        validation_warnings.append("record-length-not-8-byte-aligned")
    if extent_size < 16:
        validation_warnings.append("v4-extent-size-too-small")
    if extent_table_offset + expected_extent_bytes > length:
        validation_warnings.append("v4-extents-overrun-record")
    if extent_count > USN_V4_EXTENT_PREVIEW_LIMIT:
        validation_warnings.append("v4-extent-preview-limit-reached")
    if reason and not reason_flag_names:
        validation_warnings.append("unknown-reason-flags")
    if unknown_reason_mask:
        validation_warnings.append("reason-has-unknown-bits")
    if reason == 0:
        validation_warnings.append("empty-reason")
    validation_status = "valid" if not validation_warnings else "valid-with-warnings"
    return {
        "record_offset": offset,
        "record_cursor": offset,
        "next_record_cursor": record_end_offset,
        "record_end_offset": record_end_offset,
        "record_length": length,
        "record_payload_bytes": extent_table_offset + len(extents) * extent_size,
        "record_padding_bytes": max(length - (extent_table_offset + len(extents) * extent_size), 0),
        "record_size_class": usn_record_size_class(length),
        "major_version": 4,
        "minor_version": int_from(record_blob, 6, 2),
        "file_reference_number": int_from(record_blob, 8, 16),
        "parent_file_reference_number": int_from(record_blob, 24, 16),
        "file_reference_number_decoded": decode_usn_file_reference(int_from(record_blob, 8, 16), 16),
        "parent_file_reference_number_decoded": decode_usn_file_reference(int_from(record_blob, 24, 16), 16),
        "usn": int_from(record_blob, 40, 8),
        "timestamp": "",
        "timestamp_filetime": 0,
        "reason": reason_string(reason),
        "reason_raw": reason,
        "reason_flags": reason_flag_names,
        "unknown_reason_mask": unknown_reason_mask,
        "source_info": source_info,
        "source_info_flags": flag_names(source_info, USN_SOURCE_INFO_FLAGS),
        "unknown_source_info_mask": unknown_source_info_mask,
        "security_id": 0,
        "file_attributes": 0,
        "file_attribute_names": [],
        "unknown_file_attribute_mask": 0,
        "file_name_length": 0,
        "file_name_offset": 0,
        "file_name_character_count": 0,
        "file_name_decode_status": "not-present-usn-v4",
        "file_name": "",
        "deleted_hint": "FILE_DELETE" in reason_flag_names,
        "rename_hint": rename_hint(reason_flag_names),
        "v4_remaining_extents": remaining_extents,
        "v4_extent_count": extent_count,
        "v4_extent_size": extent_size,
        "v4_extent_preview_limit": USN_V4_EXTENT_PREVIEW_LIMIT,
        "v4_extents": extents,
        "validation_status": validation_status,
        "validation_warnings": validation_warnings,
        "validation_checks": {
            "record_length_aligned": length % 8 == 0,
            "record_cursor_progresses": record_end_offset > offset,
            "filename_bounds_valid": True,
            "filename_utf16_valid": True,
            "filetime_plausible": True,
            "version_supported": True,
            "v4_extent_bounds_valid": extent_bounds_valid,
            "v4_extent_count_matches": len(extents) == min(extent_count, USN_V4_EXTENT_PREVIEW_LIMIT),
            "v4_no_filename_by_design": True,
            "known_reason_bits_only": unknown_reason_mask == 0,
            "large_record": length >= USN_LARGE_RECORD_THRESHOLD,
        },
        "parser_confidence": 0.82 if validation_status == "valid" else 0.68,
    }


def usn_validation_warnings(
    *,
    length: int,
    name_length: int,
    name_offset: int,
    major: int,
    timestamp: str,
    reason: int,
    reason_flag_names: list[str],
    unknown_reason_mask: int,
    file_name_decode_status: str,
) -> list[str]:
    warnings: list[str] = []
    if major not in {2, 3}:
        warnings.append("unsupported-usn-record-version")
    if length % 8:
        warnings.append("record-length-not-8-byte-aligned")
    if name_length % 2:
        warnings.append("filename-length-not-utf16-even")
    if name_offset % 2:
        warnings.append("filename-offset-not-utf16-even")
    if not timestamp:
        warnings.append("invalid-filetime")
    if reason and not reason_flag_names:
        warnings.append("unknown-reason-flags")
    if unknown_reason_mask:
        warnings.append("reason-has-unknown-bits")
    if reason == 0:
        warnings.append("empty-reason")
    if file_name_decode_status != "valid":
        warnings.append("filename-invalid-utf16")
    return warnings


def usn_record_size_class(length: int) -> str:
    return "large" if length >= USN_LARGE_RECORD_THRESHOLD else "standard"


def decode_usn_file_reference(value: int, size: int) -> dict[str, object]:
    if size == 8:
        decoded = split_mft_reference(value)
        return {
            "format": "mft-reference-64",
            "record_number": decoded["record_number"],
            "sequence_number": decoded["sequence_number"],
        }
    decoded_id: dict[str, object] = {"format": "file-id-128", "hex": f"{value:032x}"}
    # WHY: Record format: on NTFS a FILE_ID_128 is the 64-bit file reference with zeros above it.
    return {**decoded_id, **split_mft_reference(value)} if value < 1 << 64 else decoded_id


def unknown_flag_mask(value: int, names: Mapping[int, str]) -> int:
    known = 0
    for flag in names:
        known |= flag
    return value & ~known


def rename_hint(reason_flag_names: list[str]) -> str:
    has_old = "RENAME_OLD_NAME" in reason_flag_names
    has_new = "RENAME_NEW_NAME" in reason_flag_names
    if has_old and has_new:
        return "rename-old-and-new"
    if has_old:
        return "rename-old-name"
    if has_new:
        return "rename-new-name"
    return ""


def reason_flags(value: int) -> list[str]:
    return [name for flag, name in USN_REASON_FLAGS.items() if value & flag]


def reason_string(value: int) -> str:
    flags = reason_flags(value)
    return "|".join(flags) if flags else f"0x{value:08x}"
