"""Citation manifests, viewer locators and parser depth manifests of NTFS rows."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import (
    NATIVE_SCAN_LIMIT,
    NTFS_FILESYSTEM_CAPABILITIES,
    PARSER_VERSION,
    USN_RECORD_SCAN_LIMIT,
    USN_V4_EXTENT_PREVIEW_LIMIT,
)
from .review import ntfs_reportability_decision, trusted_ntfs_diff_status
from .values import ntfs_stable_sha256


def mft_parser_depth_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    sequence_validation = (
        details.get("sequence_validation")
        if isinstance(details.get("sequence_validation"), Mapping)
        else {}
    )
    usa_fixup_application = (
        details.get("usa_fixup_application")
        if isinstance(details.get("usa_fixup_application"), Mapping)
        else {}
    )
    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    full_profile = (
        details.get("mft_full_parser_profile")
        if isinstance(details.get("mft_full_parser_profile"), Mapping)
        else {}
    )
    path_profile = (
        details.get("mft_path_reconstruction_profile")
        if isinstance(details.get("mft_path_reconstruction_profile"), Mapping)
        else {}
    )
    attribute_list_profile = (
        details.get("mft_attribute_list_profile")
        if isinstance(details.get("mft_attribute_list_profile"), Mapping)
        else {}
    )
    data_run_summary = (
        details.get("mft_data_run_summary")
        if isinstance(details.get("mft_data_run_summary"), Mapping)
        else {}
    )
    file_name_entries = [
        item for item in details.get("file_name_entries") or [] if isinstance(item, Mapping)
    ]
    data_attributes = [
        item for item in details.get("data_attributes") or [] if isinstance(item, Mapping)
    ]
    attribute_types = [str(item) for item in details.get("attribute_types") or []]
    nonresident_data = [item for item in data_attributes if item.get("resident") is False]
    resident_data = [item for item in data_attributes if item.get("resident") is not False]
    reportability = ntfs_reportability_decision("mft", report_grade, details)
    source = {
        "source_path": str(details.get("source_path") or ""),
        "source_sha256": str(hashes.get("sha256") or ""),
        "source_format": str(details.get("source_format") or ""),
        "source_index": details.get("source_index", ""),
        "record_offset": details.get("record_offset", ""),
    }
    record_identity = {
        "record_number": str(details.get("record_number") or ""),
        "sequence_number": details.get("sequence_number", ""),
        "in_use": bool(details.get("in_use")),
        "directory": bool(details.get("directory")),
        "file_path": str(details.get("file_path") or ""),
        "file_names": [str(item.get("file_name") or "") for item in file_name_entries if item.get("file_name")][:10],
        "parent_references": [
            dict(item.get("parent_reference") or {})
            for item in file_name_entries
            if isinstance(item.get("parent_reference"), Mapping)
        ][:10],
        "path_candidates": list(details.get("path_candidates") or [])[:10],
    }
    manifest_payload = {
        "manifest_version": "mft-parser-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-011-015",
        "item_number": 12,
        "gap_id": "#12",
        "artifact_type": "mft-record",
        "source": source,
        "record_identity": record_identity,
        "record_identity_hash": ntfs_stable_sha256(record_identity),
        "usa_validation": {
            "magic_valid": bool(validation_checks.get("magic_valid")),
            "sequence_fixup_valid": bool(validation_checks.get("sequence_fixup_valid")),
            "sequence_validation_status": str(sequence_validation.get("status") or details.get("validation_status") or "unknown"),
            "update_sequence_offset": sequence_validation.get("update_sequence_offset", ""),
            "update_sequence_count": sequence_validation.get("update_sequence_count", ""),
            "repaired_sector_trailer_count": sequence_validation.get("repaired_sector_trailer_count", 0),
            "warnings": list(sequence_validation.get("warnings") or [])[:25],
        },
        "usa_fixup_application": {
            "status": str(usa_fixup_application.get("status") or "not-attached"),
            "applied": bool(usa_fixup_application.get("applied")),
            "restored_sector_trailer_count": int(usa_fixup_application.get("restored_sector_trailer_count") or 0),
            "record_sha256_before": str(usa_fixup_application.get("record_sha256_before") or ""),
            "record_sha256_after": str(usa_fixup_application.get("record_sha256_after") or ""),
            "warnings": list(usa_fixup_application.get("warnings") or [])[:25],
        },
        "attribute_decoding": {
            "attribute_count": int(details.get("attribute_count") or 0),
            "attribute_types": attribute_types,
            "has_standard_information": "$STANDARD_INFORMATION" in attribute_types
            or bool(validation_checks.get("has_standard_information_attribute")),
            "has_file_name": "$FILE_NAME" in attribute_types
            or bool(validation_checks.get("has_file_name_attribute")),
            "has_data": "$DATA" in attribute_types
            or bool(validation_checks.get("has_data_attribute")),
            "has_attribute_list": bool(attribute_list_profile.get("present")),
            "attribute_list_entry_count": int(attribute_list_profile.get("entry_count") or 0),
            "attribute_list_resolution_available": bool(NTFS_FILESYSTEM_CAPABILITIES["mft_attribute_list_resolution"]),
            "bounded_attribute_list_resolution_available": bool(attribute_list_profile.get("resolved")),
            "bounded_attribute_list_resolved_entry_count": int(attribute_list_profile.get("resolved_entry_count") or 0),
            "bounded_attribute_list_unresolved_entry_count": int(attribute_list_profile.get("unresolved_entry_count") or 0),
            "attribute_list_resolution_status": str(attribute_list_profile.get("resolution_status") or ""),
            "attribute_list_resolution_profile_hash": ntfs_stable_sha256(
                attribute_list_profile.get("bounded_resolution_profile") or {}
            ),
            "attribute_list_blockers": list(attribute_list_profile.get("blockers") or []),
        },
        "data_run_decoding": {
            "data_attribute_count": int(data_run_summary.get("data_attribute_count") or len(data_attributes)),
            "resident_data_attribute_count": int(data_run_summary.get("resident_data_attribute_count") or len(resident_data)),
            "nonresident_data_attribute_count": int(data_run_summary.get("nonresident_data_attribute_count") or len(nonresident_data)),
            "runlist_preview_count": int(data_run_summary.get("preview_run_count") or 0),
            "sparse_preview_run_count": int(data_run_summary.get("sparse_preview_run_count") or 0),
            "preview_cluster_count": int(data_run_summary.get("preview_cluster_count") or 0),
            "decode_statuses": dict(data_run_summary.get("decode_statuses") or {}),
            "full_nonresident_runlist_decode_available": bool(NTFS_FILESYSTEM_CAPABILITIES["mft_full_nonresident_runlist_decode"]),
            "report_grade_blockers": list(data_run_summary.get("blockers") or []),
        },
        "path_reconstruction": {
            "best_available_path": str(path_profile.get("best_available_path") or details.get("file_path") or ""),
            "parent_record_number": path_profile.get("parent_record_number", ""),
            "parent_sequence_number": path_profile.get("parent_sequence_number", ""),
            "source_mode": str(path_profile.get("source_mode") or "unknown"),
            "bounded_parent_cache_used": bool(path_profile.get("bounded_parent_cache_used")),
            "full_volume_path_cache_used": bool(path_profile.get("full_volume_path_cache_used")),
            "full_volume_path_reconstruction_complete": bool(NTFS_FILESYSTEM_CAPABILITIES["full_volume_path_reconstruction"]),
            "safe_report_wording": str(path_profile.get("safe_report_wording") or ""),
            "blockers": list(path_profile.get("blockers") or []),
        },
        "decoded_components": dict(full_profile.get("decoded_components") or {}),
        "citation_refs": [
            {
                "kind": "mft-record-header",
                "record_number": str(details.get("record_number") or ""),
                "record_offset": details.get("record_offset", ""),
            },
            {
                "kind": "mft-usa-validation",
                "status": str(sequence_validation.get("status") or details.get("validation_status") or "unknown"),
            },
            {
                "kind": "mft-usa-fixup-application",
                "status": str(usa_fixup_application.get("status") or "not-attached"),
                "restored_sector_trailer_count": int(usa_fixup_application.get("restored_sector_trailer_count") or 0),
            },
            {
                "kind": "mft-attribute-list",
                "present": bool(attribute_list_profile.get("present")),
                "resolution_status": str(attribute_list_profile.get("resolution_status") or ""),
                "bounded_resolution_available": bool(attribute_list_profile.get("resolved")),
                "resolved_entry_count": int(attribute_list_profile.get("resolved_entry_count") or 0),
                "unresolved_entry_count": int(attribute_list_profile.get("unresolved_entry_count") or 0),
            },
            {
                "kind": "mft-data-run-preview",
                "runlist_preview_count": int(data_run_summary.get("preview_run_count") or 0),
                "full_decode_available": bool(NTFS_FILESYSTEM_CAPABILITIES["mft_full_nonresident_runlist_decode"]),
            },
            {
                "kind": "mft-parent-path-reconstruction",
                "source_mode": str(path_profile.get("source_mode") or "unknown"),
                "full_volume_path_reconstruction_complete": bool(NTFS_FILESYSTEM_CAPABILITIES["full_volume_path_reconstruction"]),
            },
        ],
        "reportability": {
            "allowed_use": reportability["allowed_use"],
            "decision": reportability["decision"],
            "report_grade_ready": bool(report_grade.get("report_grade_ready")),
            "commercial_grade_ready": False,
            "full_path_complete": False,
            "file_content_complete": False,
            "blockers": reportability["blockers"],
        },
        "required_before_commercial_grade": [
            "resolve ATTRIBUTE_LIST extension records and merge base/extension attributes",
            "fully decode and validate nonresident runlists over physical cluster ranges",
            "reconstruct paths from a full-volume FRN cache with hardlink namespace handling",
            "diff record identity, timestamps, paths, and data-run facts against trusted tool output",
        ],
    }
    manifest_payload["manifest_sha256"] = ntfs_stable_sha256(manifest_payload)
    return manifest_payload


def usn_timeline_depth_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    replay_profile = (
        details.get("usn_journal_replay_profile")
        if isinstance(details.get("usn_journal_replay_profile"), Mapping)
        else {}
    )
    transition_profile = (
        details.get("usn_replay_transition_profile")
        if isinstance(details.get("usn_replay_transition_profile"), Mapping)
        else {}
    )
    cursor_profile = (
        details.get("usn_cursor_pagination_profile")
        if isinstance(details.get("usn_cursor_pagination_profile"), Mapping)
        else {}
    )
    bounded_path = (
        details.get("usn_bounded_mft_path")
        if isinstance(details.get("usn_bounded_mft_path"), Mapping)
        else {}
    )
    reportability = ntfs_reportability_decision("usn", report_grade, details)
    source = {
        "source_path": str(details.get("source_path") or ""),
        "source_sha256": str(hashes.get("sha256") or ""),
        "source_format": str(details.get("source_format") or ""),
        "source_index": details.get("source_index", ""),
        "record_cursor": details.get("record_cursor", ""),
        "next_record_cursor": details.get("next_record_cursor", ""),
    }
    record_identity = {
        "usn": details.get("usn", ""),
        "file_reference_number": str(details.get("record_number") or ""),
        "parent_reference": str(details.get("parent_reference") or ""),
        "file_name": str(details.get("file_path") or ""),
        "timestamp": str(details.get("timestamp") or ""),
        "major_version": details.get("major_version", ""),
        "minor_version": details.get("minor_version", ""),
    }
    manifest_payload = {
        "manifest_version": "usn-timeline-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-011-015",
        "item_number": 13,
        "gap_id": "#13",
        "artifact_type": "usn-record",
        "source": source,
        "record_identity": record_identity,
        "record_identity_hash": ntfs_stable_sha256(record_identity),
        "record_layout_validation": {
            "validation_status": str(details.get("validation_status") or "unknown"),
            "record_length": details.get("record_length", ""),
            "record_payload_bytes": details.get("record_payload_bytes", ""),
            "record_padding_bytes": details.get("record_padding_bytes", ""),
            "record_cursor_progresses": bool(validation_checks.get("record_cursor_progresses")),
            "record_length_aligned": bool(validation_checks.get("record_length_aligned")),
            "version_supported": bool(validation_checks.get("version_supported")),
            "filename_utf16_valid": bool(validation_checks.get("filename_utf16_valid")),
            "large_record": bool(validation_checks.get("large_record")),
            "warnings": list(details.get("validation_warnings") or [])[:25],
        },
        "change_semantics": {
            "reason_flags": list(details.get("reason_flags") or []),
            "source_info_flags": list(details.get("source_info_flags") or []),
            "file_attribute_names": list(details.get("file_attribute_names") or []),
            "deleted_hint": bool(details.get("deleted_hint")),
            "rename_hint": str(details.get("rename_hint") or ""),
            "transition_class": str(transition_profile.get("transition_class") or ""),
            "requires_previous_state": bool(transition_profile.get("requires_previous_state")),
            "standalone_timeline_fact": False,
        },
        "path_correlation": {
            "status": str(bounded_path.get("status") or ""),
            "path_candidate": str(bounded_path.get("path_candidate") or ""),
            "path_source": str(bounded_path.get("path_source") or ""),
            "file_reference_cache_hit": bool(bounded_path.get("file_reference_cache_hit")),
            "parent_reference_cache_hit": bool(bounded_path.get("parent_reference_cache_hit")),
            "complete_within_bounded_mft_cache": bool(bounded_path.get("complete_within_bounded_mft_cache")),
            "full_frn_path_cache_replay_done": bool(NTFS_FILESYSTEM_CAPABILITIES["usn_full_journal_replay"]),
            "blockers": list(bounded_path.get("blockers") or []),
        },
        "cursor_pagination": {
            "record_cursor": details.get("record_cursor", ""),
            "next_record_cursor": details.get("next_record_cursor", ""),
            "record_end_offset": details.get("record_end_offset", ""),
            "safe_for_cursor_api": bool(cursor_profile.get("safe_for_cursor_api")),
            "cursor_progress_validated": bool(validation_checks.get("record_cursor_progresses")),
            "large_journal_pagination_validated": False,
            "record_limit": USN_RECORD_SCAN_LIMIT,
            "scan_limit_bytes": NATIVE_SCAN_LIMIT,
            "blockers": list(cursor_profile.get("blockers") or []),
        },
        "replay_state": {
            "decoded_components": dict(replay_profile.get("decoded_components") or {}),
            "full_journal_replay_available": bool(NTFS_FILESYSTEM_CAPABILITIES["usn_full_journal_replay"]),
            "complete_journal_ordering_validated": False,
            "rename_delete_replay_validated": False,
            "trusted_timeline_diff_status": trusted_ntfs_diff_status("usn", details),
            "blockers": [
                "usn-frn-path-cache-replay-required",
                "usn-complete-journal-ordering-required",
                "usn-large-journal-pagination-validation-required",
                "usn-trusted-timeline-diff-required",
            ],
        },
        "citation_refs": [
            {
                "kind": "usn-record-cursor",
                "record_cursor": details.get("record_cursor", ""),
                "next_record_cursor": details.get("next_record_cursor", ""),
                "usn": details.get("usn", ""),
            },
            {
                "kind": "usn-reason-flags",
                "reason_flags": list(details.get("reason_flags") or []),
                "reason_raw": details.get("reason_raw", 0),
            },
            {
                "kind": "usn-frn-parent-reference",
                "file_reference_number": str(details.get("record_number") or ""),
                "parent_reference": str(details.get("parent_reference") or ""),
            },
            {
                "kind": "usn-bounded-path-correlation",
                "status": str(bounded_path.get("status") or ""),
                "path_candidate": str(bounded_path.get("path_candidate") or ""),
            },
            {
                "kind": "usn-replay-validation-state",
                "full_journal_replay_available": bool(NTFS_FILESYSTEM_CAPABILITIES["usn_full_journal_replay"]),
                "trusted_timeline_diff_status": trusted_ntfs_diff_status("usn", details),
            },
        ],
        "reportability": {
            "allowed_use": reportability["allowed_use"],
            "decision": reportability["decision"],
            "report_grade_ready": bool(report_grade.get("report_grade_ready")),
            "commercial_grade_ready": False,
            "full_timeline_replayed": False,
            "blockers": reportability["blockers"],
        },
        "required_before_commercial_grade": [
            "build a complete FRN path cache from full-volume MFT records",
            "replay the complete USN journal in cursor/USN order",
            "validate rename/delete state transitions against known-answer replay rows",
            "prove cursor pagination determinism on multi-million-record journals",
            "diff critical timeline facts against MFTECmd/UsnJrnl2Csv/TSK output",
        ],
    }
    manifest_payload["manifest_sha256"] = ntfs_stable_sha256(manifest_payload)
    return manifest_payload


def ntfs_report_citation_manifest(family: str, details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("ntfs_validation_matrix") if isinstance(details.get("ntfs_validation_matrix"), list) else []
    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    artifact_type = "mft-record" if family == "mft" else "usn-record"
    row_identity = ntfs_row_identity(family, details)
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "ntfs-source-file",
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "source_format": str(details.get("source_format") or ""),
            "viewer_locator": {
                "viewer": "ntfs-source",
                "artifact_family": family,
                "source_path": str(details.get("source_path") or ""),
            },
        }
    ]
    if family == "mft":
        citation_refs.extend(ntfs_mft_citation_refs(details))
    else:
        citation_refs.extend(ntfs_usn_citation_refs(details))

    validation_passed = [
        str(item.get("id"))
        for item in matrix
        if isinstance(item, Mapping) and bool(item.get("passed"))
    ]
    validation_failed = [
        str(item.get("id"))
        for item in matrix
        if isinstance(item, Mapping) and not bool(item.get("passed"))
    ]
    reportability = ntfs_reportability_decision(family, report_grade, details)
    manifest_payload = {
        "manifest_version": "ntfs-report-citation-manifest-v1",
        "parser_version": PARSER_VERSION,
        "artifact_family": family,
        "artifact_type": artifact_type,
        "source_path": str(details.get("source_path") or ""),
        "source_sha256": str(hashes.get("sha256") or ""),
        "source_index": details.get("source_index", ""),
        "row_identity": row_identity,
        "row_identity_hash": ntfs_stable_sha256(row_identity),
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "validation_summary": {
            "passed_ids": validation_passed,
            "failed_ids": validation_failed,
            "validation_required": bool(details.get("validation_required", True)),
            "validation_status": str(details.get("validation_status") or ""),
        },
        "reportability": {
            "allowed_use": reportability["allowed_use"],
            "decision": reportability["decision"],
            "report_grade_ready": bool(report_grade.get("report_grade_ready")),
            "commercial_grade_ready": False,
            "blockers": reportability["blockers"],
        },
        "viewer_entrypoints": ntfs_viewer_entrypoints(family, details),
    }
    manifest_payload["manifest_sha256"] = ntfs_stable_sha256(manifest_payload)
    return manifest_payload


def ntfs_row_identity(family: str, details: Mapping[str, object]) -> dict[str, object]:
    if family == "mft":
        return {
            "record_number": str(details.get("record_number") or ""),
            "record_offset": details.get("record_offset", ""),
            "sequence_number": details.get("sequence_number", ""),
            "parent_reference": str(details.get("parent_reference") or ""),
            "file_path": str(details.get("file_path") or ""),
        }
    return {
        "usn": details.get("usn", ""),
        "record_cursor": details.get("record_cursor", ""),
        "next_record_cursor": details.get("next_record_cursor", ""),
        "record_length": details.get("record_length", ""),
        "file_reference_number": str(details.get("record_number") or ""),
        "parent_reference": str(details.get("parent_reference") or ""),
        "file_path": str(details.get("file_path") or ""),
    }


def ntfs_record_source_viewer_locator(family: str, details: Mapping[str, object]) -> dict[str, object]:
    source_hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    base_payload: dict[str, object] = {
        "profile_version": "ntfs-record-source-viewer-locator-v1",
        "qc_prep_item": 9,
        "artifact_family": family,
        "source_path": str(details.get("source_path") or ""),
        "source_format": str(details.get("source_format") or ""),
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "source_index": details.get("source_index", ""),
        "file_path": str(details.get("file_path") or ""),
        "timestamp": str(details.get("timestamp") or ""),
        "validation_required": bool(details.get("validation_required", True)),
        "validation_warnings": list(details.get("validation_warnings") or []),
        "commercial_grade_ready": bool(details.get("commercial_grade_ready")),
        "commercial_grade_blockers": list(
            report_grade.get("blockers")
            if isinstance(report_grade.get("blockers"), list)
            else details.get("commercial_grade_blockers") or []
        ),
        "report_citation_manifest_hash": str(details.get("ntfs_report_citation_manifest_hash") or ""),
        "required_before_report": [
            "source_sha256",
            "record offset/cursor",
            "decoded FRN identity",
            "path confidence",
            "trusted parser diff for report-grade claims",
        ],
    }
    if family == "mft":
        path_profile = (
            details.get("mft_path_reconstruction_profile")
            if isinstance(details.get("mft_path_reconstruction_profile"), Mapping)
            else {}
        )
        parent_decoded = (
            details.get("parent_reference_decoded")
            if isinstance(details.get("parent_reference_decoded"), Mapping)
            else {}
        )
        payload = {
            **base_payload,
            "viewer": "ntfs-mft-record",
            "record_locator_type": "mft-file-record",
            "record_number": str(details.get("record_number") or ""),
            "frn": str(details.get("record_number") or ""),
            "frn_record_number": details.get("record_number", ""),
            "parent_frn": str(details.get("parent_reference") or ""),
            "parent_frn_record_number": parent_decoded.get("record_number", ""),
            "parent_sequence": parent_decoded.get("sequence_number", ""),
            "sequence": details.get("sequence_number", ""),
            "usn": "",
            "reason_flags": [],
            "record_offset": details.get("record_offset", ""),
            "record_cursor": "",
            "next_record_cursor": "",
            "path_confidence": str(path_profile.get("source_mode") or ""),
            "path_candidate": str(path_profile.get("best_available_path") or details.get("file_path") or ""),
            "source_citation": (
                f"$MFT record {details.get('record_number', '')} "
                f"seq {details.get('sequence_number', '')} "
                f"offset {details.get('record_offset', '')} "
                f"path {details.get('file_path', '')}"
            ).strip(),
            "viewer_actions": [
                {
                    "label": "Open raw MFT record",
                    "viewer": "hex",
                    "byte_offset": details.get("record_offset", ""),
                },
                {
                    "label": "Inspect decoded MFT attributes",
                    "viewer": "mft-attributes",
                    "record_number": str(details.get("record_number") or ""),
                },
            ],
        }
    else:
        file_ref_decoded = (
            details.get("file_reference_number_decoded")
            if isinstance(details.get("file_reference_number_decoded"), Mapping)
            else {}
        )
        parent_ref_decoded = (
            details.get("parent_file_reference_number_decoded")
            if isinstance(details.get("parent_file_reference_number_decoded"), Mapping)
            else {}
        )
        bounded_path = (
            details.get("usn_bounded_mft_path") if isinstance(details.get("usn_bounded_mft_path"), Mapping) else {}
        )
        payload = {
            **base_payload,
            "viewer": "ntfs-usn-record",
            "record_locator_type": "usn-change-record",
            "record_number": str(details.get("record_number") or ""),
            "frn": str(details.get("record_number") or ""),
            "frn_record_number": file_ref_decoded.get("record_number", ""),
            "parent_frn": str(details.get("parent_reference") or ""),
            "parent_frn_record_number": parent_ref_decoded.get("record_number", ""),
            "parent_sequence": parent_ref_decoded.get("sequence_number", ""),
            "sequence": file_ref_decoded.get("sequence_number", ""),
            "usn": details.get("usn", ""),
            "reason_flags": list(details.get("reason_flags") or []),
            "record_offset": details.get("record_offset", ""),
            "record_cursor": details.get("record_cursor", ""),
            "next_record_cursor": details.get("next_record_cursor", ""),
            "path_confidence": str(bounded_path.get("status") or "usn-file-name-only"),
            "path_candidate": str(bounded_path.get("path_candidate") or details.get("file_path") or ""),
            "source_citation": (
                f"USN {details.get('usn', '')} "
                f"FRN {details.get('record_number', '')} "
                f"parent {details.get('parent_reference', '')} "
                f"cursor {details.get('record_cursor', '')} "
                f"reason {','.join(str(item) for item in details.get('reason_flags') or [])} "
                f"path {details.get('file_path', '')}"
            ).strip(),
            "viewer_actions": [
                {
                    "label": "Open raw USN record",
                    "viewer": "hex",
                    "byte_offset": details.get("record_cursor", ""),
                },
                {
                    "label": "Inspect reason and FRN decode",
                    "viewer": "usn-record",
                    "usn": details.get("usn", ""),
                },
            ],
        }
    payload["locator_sha256"] = ntfs_stable_sha256(payload)
    return payload


def ntfs_mft_citation_refs(details: Mapping[str, object]) -> list[dict[str, object]]:
    refs: list[dict[str, object]] = [
        {
            "kind": "mft-record-offset",
            "record_number": str(details.get("record_number") or ""),
            "record_offset": details.get("record_offset", ""),
            "sequence_number": details.get("sequence_number", ""),
            "viewer_locator": {
                "viewer": "mft-record-offset",
                "record_number": str(details.get("record_number") or ""),
                "byte_offset": details.get("record_offset", ""),
            },
        }
    ]
    usa_fixup_application = (
        details.get("usa_fixup_application")
        if isinstance(details.get("usa_fixup_application"), Mapping)
        else {}
    )
    if usa_fixup_application:
        refs.append(
            {
                "kind": "mft-usa-fixup-application",
                "status": str(usa_fixup_application.get("status") or ""),
                "applied": bool(usa_fixup_application.get("applied")),
                "restored_sector_trailer_count": int(usa_fixup_application.get("restored_sector_trailer_count") or 0),
                "record_sha256_before": str(usa_fixup_application.get("record_sha256_before") or ""),
                "record_sha256_after": str(usa_fixup_application.get("record_sha256_after") or ""),
                "viewer_locator": {
                    "viewer": "mft-usa-fixup",
                    "record_number": str(details.get("record_number") or ""),
                    "byte_offset": details.get("record_offset", ""),
                },
            }
        )
    file_name_entries = [item for item in details.get("file_name_entries") or [] if isinstance(item, Mapping)]
    if details.get("file_path") or file_name_entries:
        refs.append(
            {
                "kind": "mft-file-name-attribute",
                "file_path": str(details.get("file_path") or ""),
                "parent_reference": str(details.get("parent_reference") or ""),
                "file_name_entry_count": len(file_name_entries),
                "path_hash": ntfs_stable_sha256(
                    {
                        "file_path": str(details.get("file_path") or ""),
                        "file_name_entries": file_name_entries[:5],
                    }
                ),
                "viewer_locator": {
                    "viewer": "mft-file-name",
                    "record_number": str(details.get("record_number") or ""),
                    "attribute": "$FILE_NAME",
                },
            }
        )
    data_attributes = [item for item in details.get("data_attributes") or [] if isinstance(item, Mapping)]
    if data_attributes:
        first_data = data_attributes[0]
        refs.append(
            {
                "kind": "mft-data-attribute",
                "data_attribute_count": len(data_attributes),
                "resident": bool(first_data.get("resident")),
                "runlist_decode_status": str(first_data.get("runlist_decode_status") or ""),
                "resident_data_hashes": first_data.get("resident_data_hashes", {}),
                "viewer_locator": {
                    "viewer": "mft-data-attribute",
                    "record_number": str(details.get("record_number") or ""),
                    "attribute": "$DATA",
                },
            }
        )
    attribute_list_entries = [item for item in details.get("attribute_list_entries") or [] if isinstance(item, Mapping)]
    if attribute_list_entries:
        refs.append(
            {
                "kind": "mft-attribute-list",
                "attribute_list_entry_count": len(attribute_list_entries),
                "extension_resolution_status": "detected-not-resolved",
                "viewer_locator": {
                    "viewer": "mft-attribute-list",
                    "record_number": str(details.get("record_number") or ""),
                    "attribute": "$ATTRIBUTE_LIST",
                },
            }
        )
    return refs


def ntfs_usn_citation_refs(details: Mapping[str, object]) -> list[dict[str, object]]:
    refs: list[dict[str, object]] = [
        {
            "kind": "usn-record-cursor",
            "usn": details.get("usn", ""),
            "record_cursor": details.get("record_cursor", ""),
            "next_record_cursor": details.get("next_record_cursor", ""),
            "record_length": details.get("record_length", ""),
            "viewer_locator": {
                "viewer": "usn-record-cursor",
                "byte_offset": details.get("record_cursor", ""),
                "usn": details.get("usn", ""),
            },
        }
    ]
    if details.get("reason_flags"):
        refs.append(
            {
                "kind": "usn-reason-flags",
                "reason_flags": list(details.get("reason_flags") or []),
                "reason_raw": details.get("reason_raw", 0),
                "viewer_locator": {
                    "viewer": "usn-reason",
                    "byte_offset": details.get("record_cursor", ""),
                },
            }
        )
    if details.get("rename_hint") or details.get("deleted_hint"):
        refs.append(
            {
                "kind": "usn-rename-delete-timeline-hint",
                "rename_hint": str(details.get("rename_hint") or ""),
                "deleted_hint": bool(details.get("deleted_hint")),
                "file_reference_number": str(details.get("record_number") or ""),
                "parent_reference": str(details.get("parent_reference") or ""),
                "viewer_locator": {
                    "viewer": "usn-transition",
                    "byte_offset": details.get("record_cursor", ""),
                    "timestamp": str(details.get("timestamp") or ""),
                },
            }
        )
    bounded_path = details.get("usn_bounded_mft_path") if isinstance(details.get("usn_bounded_mft_path"), Mapping) else {}
    if bounded_path.get("path_candidate"):
        refs.append(
            {
                "kind": "usn-bounded-mft-path-candidate",
                "path_candidate": str(bounded_path.get("path_candidate") or ""),
                "path_source": str(bounded_path.get("path_source") or ""),
                "file_reference_number": bounded_path.get("file_reference_number", ""),
                "parent_file_reference_number": bounded_path.get("parent_file_reference_number", ""),
                "viewer_locator": {
                    "viewer": "usn-mft-path-correlation",
                    "byte_offset": details.get("record_cursor", ""),
                    "usn": details.get("usn", ""),
                },
            }
        )
    raw = details.get("raw") if isinstance(details.get("raw"), Mapping) else {}
    v4_extents = list(raw.get("v4_extents") or [])
    if v4_extents:
        refs.append(
            {
                "kind": "usn-v4-extent-preview",
                "v4_extent_count": len(v4_extents),
                "v4_extents_preview": v4_extents[:USN_V4_EXTENT_PREVIEW_LIMIT],
                "viewer_locator": {
                    "viewer": "usn-v4-extents",
                    "byte_offset": details.get("record_cursor", ""),
                },
            }
        )
    return refs


def ntfs_viewer_entrypoints(family: str, details: Mapping[str, object]) -> list[dict[str, object]]:
    if family == "mft":
        return [
            {
                "label": "Open raw MFT record",
                "viewer": "hex",
                "source_path": str(details.get("source_path") or ""),
                "byte_offset": details.get("record_offset", ""),
            },
            {
                "label": "Inspect decoded MFT attributes",
                "viewer": "mft-attributes",
                "record_number": str(details.get("record_number") or ""),
            },
        ]
    return [
        {
            "label": "Open raw USN record",
            "viewer": "hex",
            "source_path": str(details.get("source_path") or ""),
            "byte_offset": details.get("record_cursor", ""),
        },
        {
            "label": "Inspect USN timeline transition",
            "viewer": "usn-transition",
            "usn": details.get("usn", ""),
            "file_reference_number": str(details.get("record_number") or ""),
        },
    ]
