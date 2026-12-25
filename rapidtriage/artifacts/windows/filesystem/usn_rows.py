"""Artifact rows for a native $UsnJrnl and its change records."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.recovery import (
    CANDIDATE_KIND_DELETED_ENTRY,
    CANDIDATE_KIND_EXISTING,
    build_recovery_record,
)
from ..._shared import mapping_field
from ..common import build_forensic_review
from .constants import (
    NATIVE_SCAN_LIMIT,
    NTFS_FILESYSTEM_CAPABILITIES,
    PARSER_VERSION,
    PROVIDER_NAME,
    USN_RECORD_SCAN_LIMIT,
    USN_REPORT_GRADE_BLOCKERS,
)
from .manifests import attach_record_review
from .review import (
    ntfs_commercial_uplift_evidence,
    ntfs_core_accuracy_gates,
    ntfs_report_grade_assessment,
    ntfs_validation_matrix,
    usn_journal_replay_profile,
)
from .source_files import HashedPrefix, file_hashes, read_hashed_prefix
from .usn_paths import (
    usn_bounded_mft_path_correlation,
    usn_record_number_from_record,
    usn_sequence_number_from_record,
)
from .usn_records import (
    scan_usn_journal,
    usn_cursor_pagination_profile,
    usn_scan_cursor_window_profile,
)
from .usn_replay import usn_replay_inventory_profile, usn_replay_transition_profile
from .values import count_many, count_values, extract_utf16_strings


def build_usn_journal_inventory_record(
    path: Path,
    mft_path_cache: Mapping[int, Mapping[str, object]] | None = None,
    *,
    source: HashedPrefix | None = None,
    event_paths: Mapping[object, object] | None = None,
) -> ArtifactRecord:
    """``event_paths``: the path at that moment by ``record_offset``, for the records that have one."""
    source = source or read_hashed_prefix(path, NATIVE_SCAN_LIMIT)
    resolved_source_hashes = dict(source.hashes)
    stat_result = path.stat()
    blob, scan = scan_usn_journal(path, source.data)
    scan["scan_truncated"] = stat_result.st_size > scan["scan_end_offset"]
    if scan["scan_truncated"] and not scan["next_cursor_available"]:
        scan.update(next_cursor_offset=scan["last_scanned_offset"], resume_start_offset=scan["last_scanned_offset"], next_cursor_available=True)
        scan["cursor_window_profile"] = usn_scan_cursor_window_profile(scan)
    records = list(scan["records"])
    for record in records:
        if event_paths and record["record_offset"] in event_paths:
            record["event_path"] = event_paths[record["record_offset"]]
    scan_metadata = {key: value for key, value in scan.items() if key != "records"}
    replay_inventory = usn_replay_inventory_profile(records, scan_metadata, mft_path_cache or {})
    strings = extract_utf16_strings(blob)
    source_path = str(path.resolve())
    reason_flag_counts = count_many(record.get("reason_flags") for record in records)
    validation_checks = {
        "has_native_records": bool(records),
        "record_limit_not_reached": not bool(scan_metadata["record_limit_reached"]),
        "cursor_progress_validated": bool(records) and scan_metadata["trailing_unparsed_bytes"] >= 0,
        "has_timestamp_range": bool(scan_metadata["timestamp_range"].get("latest")),
        "full_usn_replay_available": False,
        "full_journal_pagination_validated": not bool(scan_metadata["next_cursor_available"]),
    }
    validation_matrix = ntfs_validation_matrix(validation_checks)
    report_grade = ntfs_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#13"],
        blockers=USN_REPORT_GRADE_BLOCKERS,
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="usn-journal-file",
        path=source_path,
        supported=False,
        details={
            "parser": "windows-usn-native-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-record-scan",
            "reportability": "inventory-only",
            "source_path": source_path,
            "source_format": "ntfs-usn-journal",
            "source_hashes": dict(resolved_source_hashes),
            "size": stat_result.st_size,
            "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
            "scan_bytes": len(blob),
            "scan_truncated": bool(scan_metadata["scan_truncated"] or scan_metadata["record_limit_reached"]),
            "scan_start_offset": scan_metadata["scan_start_offset"],
            "scan_end_offset": scan_metadata["scan_end_offset"],
            "scan_metadata": scan_metadata,
            "usn_replay_inventory_profile": replay_inventory,
            "record_limit": USN_RECORD_SCAN_LIMIT,
            "record_limit_reached": scan_metadata["record_limit_reached"],
            "next_cursor_offset": scan_metadata["next_cursor_offset"],
            "resume_start_offset": scan_metadata["resume_start_offset"],
            "next_cursor_available": scan_metadata["next_cursor_available"],
            "cursor_window_profile": scan_metadata["cursor_window_profile"],
            "skipped_bytes_before_records": scan_metadata["skipped_bytes_before_records"],
            "skipped_bytes_during_scan": scan_metadata["skipped_bytes_during_scan"],
            "partial_record_at_scan_end": scan_metadata["partial_record_at_scan_end"],
            "trailing_unparsed_bytes": scan_metadata["trailing_unparsed_bytes"],
            "trailing_unparsed_window_bytes": scan_metadata["trailing_unparsed_window_bytes"],
            "native_record_count": len(records),
            "recovery_candidate_inventory": {
                "schema": "candidate-kind-v1",
                "scope": "bounded-record-scan",
                "candidate_kind_counts": {
                    "deleted-entry": sum(1 for item in records if item.get("deleted_hint")),
                },
                "limitation": (
                    "USN events are journal observations; a delete event does "
                    "not establish content recoverability."
                ),
            },
            "record_validation_counts": count_values(record.get("validation_status") for record in records),
            "record_version_counts": count_values(str(record.get("major_version") or "") for record in records),
            "reason_flag_counts": reason_flag_counts,
            "record_size_class_counts": count_values(record.get("record_size_class") for record in records),
            "large_record_count": scan_metadata["large_record_count"],
            "largest_record_length": scan_metadata["largest_record_length"],
            "timestamp_range": scan_metadata["timestamp_range"],
            "record_samples": records[:50],
            "extracted_string_count": len(strings),
            "recommended_parsers": ["MFTECmd", "UsnJrnl2Csv", "The Sleuth Kit"],
            "validation_required": True,
            "validation_checks": validation_checks,
            "core_accuracy_gates": ntfs_core_accuracy_gates(
                "usn-journal-file",
                {
                    "source_path": source_path,
                    "source_hashes": dict(resolved_source_hashes),
                    "record_samples": records[:50],
                    "scan_metadata": scan_metadata,
                    "validation_checks": validation_checks,
                },
            ),
            "ntfs_validation_matrix": validation_matrix,
            "ntfs_report_grade_assessment": report_grade,
            "ntfs_native_capabilities": NTFS_FILESYSTEM_CAPABILITIES,
            "usn_journal_replay_profile": usn_journal_replay_profile(
                artifact_scope="inventory",
                details={
                    "source_path": source_path,
                    "source_hashes": dict(resolved_source_hashes),
                    "scan_metadata": scan_metadata,
                    "native_record_count": len(records),
                    "reason_flag_counts": reason_flag_counts,
                    "usn_replay_inventory_profile": replay_inventory,
                    "timestamp_range": scan_metadata["timestamp_range"],
                    "record_limit_reached": scan_metadata["record_limit_reached"],
                    "next_cursor_available": scan_metadata["next_cursor_available"],
                    "validation_checks": validation_checks,
                    "ntfs_report_grade_assessment": report_grade,
                },
            ),
            "commercial_uplift_evidence": ntfs_commercial_uplift_evidence(
                "usn",
                {
                    "source_path": source_path,
                    "source_hashes": dict(resolved_source_hashes),
                    "artifact_type": "usn-journal-file",
                    "ntfs_validation_matrix": validation_matrix,
                    "ntfs_report_grade_assessment": report_grade,
                    "native_record_count": len(records),
                    "scan_bytes": len(blob),
                    "next_cursor_available": bool(scan_metadata["next_cursor_available"]),
                },
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "note": "Native USN records are decoded when bounded v2/v3 filename records or v4 extent records are recoverable; validation counts summarize structural, cursor, size, and timestamp confidence where the format provides it. Validate critical timelines with a dedicated parser.",
        },
    )


def usn_recovery_record(record: Mapping[str, object]) -> dict[str, object]:
    """Classify a USN journal record in the unified taxonomy.

    A FILE_DELETE event is deleted-entry *evidence*, not a recovered
    object; the limitation makes that explicit. Other events are
    classified ``existing`` for schema uniformity even though a journal
    event does not assert the file's current allocation state.
    """
    if bool(record.get("deleted_hint")):
        return build_recovery_record(
            CANDIDATE_KIND_DELETED_ENTRY,
            subtype="usn-file-delete-event",
            confidence="medium",
            deletion_state="journal-observed-delete",
            source_record_id=record.get("file_reference_number"),
            source_offset=record.get("record_offset"),
            limitation=(
                "USN FILE_DELETE journal event; does not establish that the "
                "file content is recoverable."
            ),
        )
    return build_recovery_record(
        CANDIDATE_KIND_EXISTING,
        confidence="low",
        deletion_state="journal-event",
        source_record_id=record.get("file_reference_number"),
        source_offset=record.get("record_offset"),
        limitation=(
            "USN journal event record; does not assert the file's current "
            "allocation state."
        ),
    )


def build_native_usn_record(
    path: Path,
    record: Mapping[str, object],
    index: int,
    mft_path_cache: Mapping[int, Mapping[str, object]] | None = None,
    *,
    source_hashes: Mapping[str, str] | None = None,
    resolved_source_path: str = "",
) -> ArtifactRecord:
    resolved_source_hashes = dict(source_hashes) if source_hashes is not None else file_hashes(path)
    source_path_text = resolved_source_path or str(path.resolve())
    bounded_mft_path = usn_bounded_mft_path_correlation(record, mft_path_cache or {})
    file_name = str(record.get("file_name") or "")
    if "event_path" in record:
        file_path = str(record["event_path"]) or file_name
    else:
        file_path = str(bounded_mft_path["path_candidate"]) if bounded_mft_path["complete_within_bounded_mft_cache"] else file_name
    record_number = usn_record_number_from_record(record, "file_reference_number_decoded", "file_reference_number")
    details = {
        "parser": "windows-usn-native",
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-record",
        "reportability": "triage",
        "source_path": source_path_text,
        "source_format": "ntfs-usn-journal",
        "source_hashes": dict(resolved_source_hashes),
        "source_index": index,
        "artifact_family": "usn",
        "record_number": "" if record_number is None else str(record_number),
        "sequence_number": usn_sequence_number_from_record(record, "file_reference_number_decoded", "file_reference_number"),
        "file_reference_number": str(record.get("file_reference_number") or ""),
        "parent_reference": str(record.get("parent_file_reference_number") or ""),
        "file_name": file_name,
        "file_path": file_path,
        "timestamp": str(record.get("timestamp") or ""),
        "timestamp_source": "usn_filetime" if record.get("timestamp") else "invalid_or_missing_filetime",
        "deleted_hint": bool(record.get("deleted_hint")),
        "recovery": usn_recovery_record(record),
        "rename_hint": str(record.get("rename_hint") or ""),
        "reason": str(record.get("reason") or ""),
        "reason_raw": record.get("reason_raw", 0),
        "reason_flags": list(record.get("reason_flags") or []),
        "source_info": record.get("source_info", 0),
        "source_info_flags": list(record.get("source_info_flags") or []),
        "security_id": record.get("security_id", 0),
        "file_attributes": record.get("file_attributes", 0),
        "file_attribute_names": list(record.get("file_attribute_names") or []),
        "usn": record.get("usn", 0),
        "record_cursor": record.get("record_cursor", record.get("record_offset", 0)),
        "next_record_cursor": record.get("next_record_cursor", 0),
        "record_end_offset": record.get("record_end_offset", 0),
        "record_offset": record.get("record_offset", 0),
        "record_length": record.get("record_length", 0),
        "record_payload_bytes": record.get("record_payload_bytes", 0),
        "record_padding_bytes": record.get("record_padding_bytes", 0),
        "record_size_class": str(record.get("record_size_class") or ""),
        "major_version": record.get("major_version", 0),
        "minor_version": record.get("minor_version", 0),
        "file_reference_number_decoded": dict(record.get("file_reference_number_decoded") or {}),
        "parent_file_reference_number_decoded": dict(record.get("parent_file_reference_number_decoded") or {}),
        "file_name_length": record.get("file_name_length", 0),
        "file_name_character_count": record.get("file_name_character_count", 0),
        "file_name_offset": record.get("file_name_offset", 0),
        "file_name_decode_status": str(record.get("file_name_decode_status") or ""),
        "unknown_reason_mask": record.get("unknown_reason_mask", 0),
        "unknown_source_info_mask": record.get("unknown_source_info_mask", 0),
        "unknown_file_attribute_mask": record.get("unknown_file_attribute_mask", 0),
        "validation_status": str(record.get("validation_status") or "unknown"),
        "validation_warnings": list(record.get("validation_warnings") or []),
        "validation_checks": dict(record.get("validation_checks") or {}),
        "core_accuracy_gates": ntfs_core_accuracy_gates(
            "usn-record",
            {
                "source_path": source_path_text,
                "source_hashes": dict(resolved_source_hashes),
                "source_index": index,
                "file_path": file_path,
                "timestamp": str(record.get("timestamp") or ""),
                "reason_flags": list(record.get("reason_flags") or []),
                "rename_hint": str(record.get("rename_hint") or ""),
                "deleted_hint": bool(record.get("deleted_hint")),
                "record_cursor": record.get("record_cursor", record.get("record_offset", 0)),
                "next_record_cursor": record.get("next_record_cursor", 0),
                "file_reference_number_decoded": dict(record.get("file_reference_number_decoded") or {}),
                "parent_file_reference_number_decoded": dict(record.get("parent_file_reference_number_decoded") or {}),
                "validation_checks": dict(record.get("validation_checks") or {}),
            },
        ),
        "parser_confidence": record.get("parser_confidence", 0.0),
        "usn_record_evidence": usn_record_evidence(record),
        "usn_bounded_mft_path": bounded_mft_path,
        "usn_replay_transition_profile": usn_replay_transition_profile(record, bounded_mft_path),
        "usn_cursor_pagination_profile": usn_cursor_pagination_profile(record),
        "evidence_strength": "ntfs-usn-native-record",
        "validation_required": True,
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "bounded-native-usn-scan-not-full-journal-validated",
            "full-usn-replay-correlation-not-implemented",
            "large-corpus-pagination-validation-required",
        ],
        "validation_guidance": "Native USN rows validate record layout, length, cursor bounds, name bounds/UTF-16 decoding for v2/v3, v4 extent bounds/counts where present, version, and FILETIME plausibility where the format provides it. Critical timelines should still be cross-checked with MFTECmd/UsnJrnl2Csv or another dedicated parser.",
        "raw": dict(record),
        "raw_preview": json.dumps(record, ensure_ascii=False, sort_keys=True)[:2000],
    }
    attach_record_review("usn", details)
    details["forensic_review"] = build_forensic_review(
        gap_id="#13",
        artifact_goal="$UsnJrnl native change record evidence",
        primary_evidence=[
            f"file={details['file_path']}" if details.get("file_path") else "",
            f"timestamp={details['timestamp']}" if details.get("timestamp") else "",
            f"reason={','.join(details.get('reason_flags') or [])}" if details.get("reason_flags") else "",
            f"cursor={details['record_cursor']}",
        ],
        validation_required=True,
        report_grade_assessment=details["ntfs_report_grade_assessment"],
        commercial_grade_ready=False,
        caveats=[
            "Full USN replay and path-cache correlation are not complete.",
            "Large-corpus pagination requires separate validation.",
        ],
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="usn-record",
        path=source_path_text,
        supported=True,
        details=details,
    )


def usn_record_evidence(record: Mapping[str, object]) -> dict[str, object]:
    validation_checks = mapping_field(record, "validation_checks")
    return {
        "record_identity": {
            "major_version": record.get("major_version", 0),
            "minor_version": record.get("minor_version", 0),
            "usn": record.get("usn", 0),
            "record_cursor": record.get("record_cursor", record.get("record_offset", 0)),
            "next_record_cursor": record.get("next_record_cursor", 0),
        },
        "file_reference_evidence": {
            "file_reference_number_decoded": dict(record.get("file_reference_number_decoded") or {}),
            "parent_file_reference_number_decoded": dict(record.get("parent_file_reference_number_decoded") or {}),
            "file_name": str(record.get("file_name") or ""),
        },
        "change_evidence": {
            "reason_flags": list(record.get("reason_flags") or []),
            "rename_hint": str(record.get("rename_hint") or ""),
            "deleted_hint": bool(record.get("deleted_hint")),
            "file_attribute_names": list(record.get("file_attribute_names") or []),
            "timestamp": str(record.get("timestamp") or ""),
            "v4_extent_evidence": {
                "extent_count": int(record.get("v4_extent_count") or 0),
                "remaining_extents": int(record.get("v4_remaining_extents") or 0),
                "extent_size": int(record.get("v4_extent_size") or 0),
                "extents": list(record.get("v4_extents") or [])[:10],
            }
            if int(record.get("major_version") or 0) == 4
            else {},
        },
        "validation_evidence": {
            "record_validation_status": record.get("validation_status", "unknown"),
            "filename_decode_status": str(record.get("file_name_decode_status") or ""),
            "record_size_class": str(record.get("record_size_class") or ""),
            "critical_checks_passed": [
                key
                for key in (
                    "record_length_aligned",
                    "record_cursor_progresses",
                    "filename_bounds_valid",
                    "filename_utf16_valid",
                    "filetime_plausible",
                    "version_supported",
                )
                if bool(validation_checks.get(key))
            ],
            "validation_warnings": list(record.get("validation_warnings") or []),
        },
        "report_limitations": [
            "full journal replay and path cache correlation are not complete",
            "large-corpus cursor pagination requires separate validation",
        ],
    }
