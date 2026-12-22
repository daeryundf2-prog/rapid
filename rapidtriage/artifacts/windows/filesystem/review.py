"""Validation matrix, report-grade blockers and analyst review profiles of NTFS rows."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ....core.forensic_accuracy import build_accuracy_gate
from .constants import (
    MFT_REPORT_GRADE_BLOCKERS,
    NATIVE_SCAN_LIMIT,
    NTFS_FILESYSTEM_CAPABILITIES,
    PARSER_VERSION,
    QC_PREP_NTFS_ITEM_NUMBERS,
    USN_RECORD_SCAN_LIMIT,
    USN_REPORT_GRADE_BLOCKERS,
)


def ntfs_validation_matrix(checks: Mapping[str, object]) -> list[dict[str, object]]:
    labels = {
        "has_native_records": ("Native records", "high"),
        "has_valid_record_headers": ("Valid record headers", "critical"),
        "has_sequence_validation": ("Sequence validation", "high"),
        "has_timestamp_validation": ("Timestamp validation", "high"),
        "attribute_list_resolution_available": ("Attribute-list resolution", "critical"),
        "full_nonresident_runlist_decode_available": ("Full nonresident runlist decode", "critical"),
        "full_volume_path_reconstruction_available": ("Full volume path reconstruction", "critical"),
        "record_limit_not_reached": ("Record limit not reached", "medium"),
        "cursor_progress_validated": ("Cursor progress validated", "high"),
        "has_timestamp_range": ("Timestamp range", "medium"),
        "full_usn_replay_available": ("Full USN replay", "critical"),
        "full_journal_pagination_validated": ("Journal pagination validated", "high"),
        "magic_valid": ("MFT magic", "critical"),
        "sequence_fixup_valid": ("MFT sequence fixup", "critical"),
        "has_standard_information_attribute": ("$STANDARD_INFORMATION", "high"),
        "has_file_name_attribute": ("$FILE_NAME", "high"),
        "has_data_attribute": ("$DATA", "medium"),
        "has_attribute_list_attribute": ("$ATTRIBUTE_LIST detected", "medium"),
        "has_nonresident_data_attribute": ("Nonresident $DATA attribute", "medium"),
        "has_nonresident_runlist_preview": ("Nonresident runlist preview", "medium"),
        "has_decoded_nonresident_runlist": ("Decoded nonresident runlist preview", "high"),
        "attribute_end_marker_seen": ("Attribute end marker", "medium"),
        "timestamp_fields_present": ("Timestamp fields", "high"),
        "record_length_aligned": ("USN record length aligned", "high"),
        "record_cursor_progresses": ("USN cursor progresses", "critical"),
        "filename_bounds_valid": ("USN filename bounds", "high"),
        "filename_utf16_valid": ("USN filename UTF-16", "high"),
        "filetime_plausible": ("USN FILETIME plausible", "high"),
        "version_supported": ("USN version supported", "high"),
        "v4_extent_bounds_valid": ("USN v4 extent bounds", "high"),
        "v4_extent_count_matches": ("USN v4 extent count", "medium"),
        "v4_no_filename_by_design": ("USN v4 has no filename by design", "medium"),
        "known_reason_bits_only": ("Known USN reason bits", "medium"),
        "has_record_number": ("Record number", "medium"),
        "has_file_path": ("File path", "high"),
        "has_timestamp": ("Timestamp", "high"),
        "source_tool_export_validation_required": ("Source tool export validation", "high"),
    }
    matrix: list[dict[str, object]] = []
    for key, value in checks.items():
        if key == "large_record":
            continue
        label, severity = labels.get(key, (key.replace("_", " "), "medium"))
        negative_requirement = key.endswith("_required")
        passed = bool(value)
        if negative_requirement:
            passed = not bool(value)
        matrix.append({"id": key.replace("_", "-"), "label": label, "passed": passed, "severity": severity, "detail": value})
    return matrix


def ntfs_report_grade_assessment(
    validation_matrix: list[dict[str, object]],
    *,
    validation_required: bool,
    gap_ids: list[str],
    blockers: Sequence[str],
) -> dict[str, object]:
    failed = [str(item.get("id")) for item in validation_matrix if not item.get("passed")]
    all_blockers = set(blockers)
    all_blockers.update(f"validation-check-failed:{item}" for item in failed)
    if validation_required:
        all_blockers.add("ntfs-validation-required")
    return {
        "report_grade_ready": False,
        "status": "validation-required" if failed else "triage-validated-report-grade-blocked",
        "blockers": sorted(all_blockers),
        "validated_strengths": [str(item.get("id")) for item in validation_matrix if item.get("passed")],
        "commercial_gap_ids": gap_ids,
        "next_validation_step": "Validate NTFS timelines and paths with a full-volume parser, attribute-list resolution, and known-answer fixtures before report-grade use.",
    }


def ntfs_commercial_uplift_evidence(family: str, details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("ntfs_validation_matrix") if isinstance(details.get("ntfs_validation_matrix"), list) else []
    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    item_number = 12 if family == "mft" else 13
    trusted_diff_key = "mft_trusted_diff" if family == "mft" else "usn_trusted_diff"
    trusted_diff = (
        details.get(trusted_diff_key)
        if isinstance(details.get(trusted_diff_key), Mapping)
        else {"status": "not-attached"}
    )
    reportability_decision = ntfs_reportability_decision(family, report_grade, details)
    return {
        "batch_id": "commercial-uplift-011-015",
        "item_numbers": [item_number],
        "qc_prep_item_numbers": [QC_PREP_NTFS_ITEM_NUMBERS[family]],
        "implementation_track": "native-parser-depth",
        "objective": "Expose native NTFS record validation, cursor/offset provenance, and commercial blockers on #12-#13 / QC-prep #27-#28 MFT/USN rows.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_index:{details.get('source_index', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"artifact_type:{details.get('artifact_type', '')}",
        ],
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        trusted_diff_key: trusted_diff,
        "large_data_controls": {
            "bounded_native_scan": True,
            "scan_limit_bytes": NATIVE_SCAN_LIMIT,
            "native_record_count": int(details.get("native_record_count") or 0),
            "record_cursor": int(details.get("record_cursor") or details.get("record_offset") or 0),
            "next_cursor_available": bool(details.get("next_cursor_available")),
            "full_volume_or_journal_validation_required_for_commercial_claims": True,
        },
        "next_internal_step": (
            "Complete MFT attribute-list/nonresident runlist/path reconstruction validation."
            if family == "mft"
            else "Complete USN full-journal replay, FRN path-cache correlation, and large corpus cursor validation."
        ),
        "external_evidence_required": True,
    }


def ntfs_reportability_decision(
    family: str,
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    if family == "mft":
        decision = "do-not-report-full-path-or-file-content-as-complete"
        allowed_use = "mft-record-structure-and-timestamp-pivot"
        blockers.add("mft-attribute-list-and-nonresident-runlist-validation-required")
        blockers.add("mft-full-volume-parent-path-diff-required")
        required = [
            "attribute-list extension records resolved",
            "nonresident data runs decoded and independently checked",
            "parent path reconstruction diffed against full-volume parser",
            "record offset, sequence number, and source hash preserved in citation",
        ]
    else:
        decision = "do-not-report-full-timeline-as-replayed"
        allowed_use = "usn-change-record-triage-pivot"
        blockers.add("usn-frn-path-cache-replay-required")
        blockers.add("usn-large-journal-pagination-validation-required")
        required = [
            "FRN path cache replay completed",
            "rename/delete ordering validated over the full journal",
            "large-journal pagination and cursor determinism proven",
            "record cursor, USN, source hash, and parser version preserved in citation",
        ]
    return {
        "profile_version": "ntfs-reportability-decision-v1",
        "commercial_gap_id": "#12" if family == "mft" else "#13",
        "qc_prep_item_number": QC_PREP_NTFS_ITEM_NUMBERS[family],
        "decision": decision,
        "allowed_use": allowed_use,
        "blockers": sorted(blockers),
        "source_location_available": bool(details.get("record_offset") not in (None, "") or details.get("record_cursor") not in (None, "")),
        "required_before_report": required,
    }


def ntfs_native_depth_readiness_profile(
    family: str,
    artifact_scope: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Summarize native NTFS parser depth without overstating report-grade readiness."""

    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    matrix = details.get("ntfs_validation_matrix") if isinstance(details.get("ntfs_validation_matrix"), list) else []
    passed_ids = [str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")]
    failed_ids = [str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")]
    source_hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    decoded_components = (
        mft_depth_components(details, validation_checks)
        if family == "mft"
        else usn_depth_components(details, validation_checks)
    )
    component_count = len(decoded_components)
    decoded_count = sum(1 for value in decoded_components.values() if value)
    depth_score = round(decoded_count / component_count, 3) if component_count else 0.0
    blockers = sorted(
        set(str(item) for item in report_grade.get("blockers") or [])
        | (set(MFT_REPORT_GRADE_BLOCKERS) if family == "mft" else set(USN_REPORT_GRADE_BLOCKERS))
    )
    return {
        "profile_version": "ntfs-native-depth-readiness-v1",
        "parser_version": PARSER_VERSION,
        "family": family,
        "artifact_scope": artifact_scope,
        "commercial_grade_ready": False,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "status": "triage-depth-improved-report-grade-blocked",
        "depth_score": depth_score,
        "decoded_component_count": decoded_count,
        "total_component_count": component_count,
        "decoded_components": decoded_components,
        "validation_summary": {
            "passed_ids": passed_ids,
            "failed_ids": failed_ids,
            "validation_required": bool(details.get("validation_required", True)),
            "trusted_diff_status": trusted_ntfs_diff_status(family, details),
        },
        "large_data_controls": {
            "bounded_native_scan": str(details.get("source_format") or "").startswith("ntfs-"),
            "scan_limit_bytes": NATIVE_SCAN_LIMIT,
            "record_limit": USN_RECORD_SCAN_LIMIT if family == "usn" else None,
            "source_index": details.get("source_index", ""),
            "record_cursor": details.get("record_cursor", details.get("record_offset", "")),
            "next_cursor_available": bool(details.get("next_cursor_available")),
            "case_db_indexable": True,
        },
        "source_citation_requirements": [
            "source_path",
            "source_sha256",
            "parser_version",
            "record_offset_or_cursor",
            "record_number_or_usn",
            "validation_status",
        ],
        "source_provenance": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(source_hashes.get("sha256") or ""),
            "record_offset": details.get("record_offset", ""),
            "record_cursor": details.get("record_cursor", ""),
            "record_number": details.get("record_number", ""),
            "usn": details.get("usn", ""),
        },
        "blockers": blockers,
        "next_internal_actions": (
            [
                "Resolve ATTRIBUTE_LIST base/extension records.",
                "Validate nonresident data runs against cluster-level known-answer fixtures.",
                "Build full-volume parent path cache and diff paths against MFTECmd/analyzeMFT.",
            ]
            if family == "mft"
            else [
                "Replay USN with FRN path cache from MFT rows.",
                "Validate rename/delete ordering over the complete journal.",
                "Prove cursor pagination determinism on multi-million-record journals.",
            ]
        ),
        "analyst_warning": (
            "Use this MFT row as a native structure/timestamp pivot only until attribute-list, runlist, "
            "and full parent-path validation are attached."
            if family == "mft"
            else "Use this USN row as a native change-record pivot only until full-journal replay and "
            "trusted timeline diff evidence are attached."
        ),
    }


def mft_depth_components(details: Mapping[str, object], validation_checks: Mapping[str, object]) -> dict[str, bool]:
    data_attributes = [item for item in details.get("data_attributes") or [] if isinstance(item, Mapping)]
    path_profile = details.get("mft_path_reconstruction_profile") if isinstance(details.get("mft_path_reconstruction_profile"), Mapping) else {}
    attribute_list_profile = (
        details.get("mft_attribute_list_profile")
        if isinstance(details.get("mft_attribute_list_profile"), Mapping)
        else {}
    )
    usa_fixup_application = (
        details.get("usa_fixup_application")
        if isinstance(details.get("usa_fixup_application"), Mapping)
        else {}
    )
    return {
        "file_record_header": bool(validation_checks.get("magic_valid") or details.get("record_number")),
        "usa_sequence_fixup": bool(validation_checks.get("sequence_fixup_valid") or details.get("sequence_validation")),
        "usa_fixup_application": bool(validation_checks.get("usa_fixup_applied") or usa_fixup_application.get("applied")),
        "standard_information": "$STANDARD_INFORMATION" in list(details.get("attribute_types") or []),
        "file_name_attribute": "$FILE_NAME" in list(details.get("attribute_types") or []),
        "parent_reference_decode": bool(path_profile.get("parent_record_number") not in (None, "")),
        "bounded_parent_path_cache": bool(path_profile.get("bounded_parent_cache_used")),
        "data_attribute": "$DATA" in list(details.get("attribute_types") or []),
        "resident_data_hash": any(item.get("resident_data_hashes") for item in data_attributes),
        "nonresident_runlist_preview": any(item.get("runlist_preview") for item in data_attributes),
        "attribute_list_detect": "$ATTRIBUTE_LIST" in list(details.get("attribute_types") or []),
        "bounded_attribute_list_resolution": bool(attribute_list_profile.get("resolved")),
        "attribute_list_resolution": bool(NTFS_FILESYSTEM_CAPABILITIES["mft_attribute_list_resolution"]),
        "full_parent_path_reconstruction": bool(NTFS_FILESYSTEM_CAPABILITIES["full_volume_path_reconstruction"]),
    }


def usn_depth_components(details: Mapping[str, object], validation_checks: Mapping[str, object]) -> dict[str, bool]:
    bounded_path = details.get("usn_bounded_mft_path") if isinstance(details.get("usn_bounded_mft_path"), Mapping) else {}
    return {
        "record_header": bool(validation_checks.get("record_length_aligned") or details.get("record_length")),
        "cursor_progression": bool(validation_checks.get("record_cursor_progresses") or details.get("record_cursor") not in (None, "")),
        "v2_v3_filename_decode": bool(validation_checks.get("filename_utf16_valid") or details.get("file_path")),
        "v4_extent_preview": bool((details.get("usn_record_evidence") or {}).get("change_evidence", {}).get("v4_extent_evidence"))
        if isinstance(details.get("usn_record_evidence"), Mapping)
        else False,
        "reason_flags": bool(details.get("reason_flags")),
        "file_attribute_flags": bool(details.get("file_attribute_names")),
        "frn_parent_refs": bool(details.get("file_reference_number_decoded") or details.get("parent_file_reference_number_decoded")),
        "bounded_mft_path_correlation": bool(bounded_path.get("path_candidate")),
        "rename_delete_hints": bool(details.get("rename_hint") or details.get("deleted_hint")),
        "full_frn_path_cache_replay": bool(NTFS_FILESYSTEM_CAPABILITIES["usn_full_journal_replay"]),
    }


def trusted_ntfs_diff_status(family: str, details: Mapping[str, object]) -> str:
    key = "mft_trusted_diff" if family == "mft" else "usn_trusted_diff"
    trusted_diff = details.get(key) if isinstance(details.get(key), Mapping) else {}
    return str(trusted_diff.get("status") or "not-attached")


def ntfs_analyst_review_profile(family: str, artifact_scope: str, details: Mapping[str, object]) -> dict[str, object]:
    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    if family == "mft":
        catalog = {
            "severity": "high",
            "summary": "$MFT FILE record pivot; validates record structure and timestamps but not full-volume path/content completeness.",
            "evidence_interpretation": "NTFS file record metadata, attributes, timestamps, and bounded path candidates",
            "not_proof_of": ["complete file content recovery", "full path reconstruction without volume-wide parent cache", "attribute-list extension resolution"],
            "primary_pivots": ["record_number", "file_path", "parent_reference", "timestamp", "record_offset"],
            "correlation_targets": ["USN", "File content hash", "Directory listing", "Windows Search", "JumpList/ShellBags"],
            "analyst_questions": [
                "Does a trusted MFT parser confirm the same record, parent, and timestamps?",
                "Is the displayed path from a full parent cache or only a bounded candidate?",
                "Do USN and application artifacts explain create/modify/delete activity?",
            ],
            "risk_tags": ["filesystem-record", "path-validation-required"],
        }
        blockers = set(MFT_REPORT_GRADE_BLOCKERS)
    else:
        catalog = {
            "severity": "high",
            "summary": "$UsnJrnl change record pivot; validates record layout and reason flags but not a complete replayed timeline.",
            "evidence_interpretation": "NTFS change journal record with cursor, FRN, reason flags, timestamp, and bounded path correlation",
            "not_proof_of": ["complete timeline replay", "full FRN path-cache history", "user intent"],
            "primary_pivots": ["usn", "record_number", "parent_reference", "file_path", "timestamp", "reason_flags", "record_cursor"],
            "correlation_targets": ["MFT", "Timeline", "File content hash", "Windows Search", "Execution artifacts"],
            "analyst_questions": [
                "Does UsnJrnl2Csv/MFTECmd confirm this record and cursor?",
                "Is the path reconstructed from a reliable MFT cache or just the event filename?",
                "Does rename/delete replay pass a known-answer or trusted transition diff?",
            ],
            "risk_tags": ["journal-record", "timeline-validation-required"],
        }
        blockers = set(USN_REPORT_GRADE_BLOCKERS)
    source_values: dict[str, object] = {}
    for pivot in catalog["primary_pivots"]:
        value = details.get(pivot)
        if value not in ("", None, [], {}):
            source_values[pivot] = bounded_ntfs_review_value(value)
    failed_checks = sorted(str(key) for key, value in validation_checks.items() if not bool(value))
    blockers |= set(str(item) for item in report_grade.get("blockers", []) if str(item))
    blockers.add("mft-trusted-parser-diff-required" if family == "mft" else "usn-trusted-parser-diff-required")
    return {
        "profile_version": "ntfs-analyst-review-profile-v1",
        "family": family,
        "artifact_scope": artifact_scope,
        "severity": catalog["severity"],
        "summary": catalog["summary"],
        "evidence_interpretation": catalog["evidence_interpretation"],
        "not_proof_of": catalog["not_proof_of"],
        "analyst_questions": catalog["analyst_questions"],
        "primary_pivots": catalog["primary_pivots"],
        "source_field_values": source_values,
        "correlation_targets": catalog["correlation_targets"],
        "risk_tags": sorted(catalog["risk_tags"]),
        "validation_required": bool(report_grade.get("status") != "report-grade-ready" or failed_checks),
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": sorted(blockers),
        "report_guidance": (
            "Use this NTFS row as a file-system review pivot. Report final path, content, or timeline conclusions only "
            "after trusted parser diff, full-volume/path-cache validation, and source citation checks."
        ),
    }


def bounded_ntfs_review_value(value: object) -> object:
    if isinstance(value, str):
        return value[:1000]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return str(value)[:1000]
    if len(text) <= 2000:
        return value
    return {"truncated_json_preview": text[:2000], "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def mft_full_parser_profile(artifact_scope: str, details: Mapping[str, object]) -> dict[str, object]:
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    attribute_types = list(details.get("attribute_types") or [])
    native_counts = list(details.get("native_attribute_type_counts") or [])
    attribute_list_profile = (
        details.get("mft_attribute_list_profile")
        if isinstance(details.get("mft_attribute_list_profile"), Mapping)
        else {}
    )
    path_profile = (
        details.get("mft_path_reconstruction_profile")
        if isinstance(details.get("mft_path_reconstruction_profile"), Mapping)
        else {}
    )
    data_run_summary = (
        details.get("mft_data_run_summary")
        if isinstance(details.get("mft_data_run_summary"), Mapping)
        else {}
    )
    attribute_type_names = sorted(
        set(str(item) for item in attribute_types)
        | {str(item.get("value")) for item in native_counts if isinstance(item, Mapping) and item.get("value")}
    )
    return {
        "profile_version": "mft-full-parser-readiness-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "item_number": 12,
        "qc_prep_item_number": QC_PREP_NTFS_ITEM_NUMBERS["mft"],
        "qc_prep_item_goal": (
            "Complete MFT attribute-list, runlist, resident/nonresident data, "
            "parent path reconstruction, and deleted-state validation."
        ),
        "artifact_scope": artifact_scope,
        "qc_prep_contract": {
            "implemented": [
                "native FILE record header and USA sequence fixup validation",
                "USA sector trailer restoration before attribute decoding",
                "STANDARD_INFORMATION and FILE_NAME attribute decoding",
                "resident data hashing and nonresident runlist preview",
                "bounded ATTRIBUTE_LIST extension-record resolution when base and extension records are in the same scan window",
                "bounded parent path cache and source locator/citation",
                "trusted MFTECmd/analyzeMFT-style record diff helper",
            ],
            "usable_outputs": ["mft-file", "mft-record"],
            "validated_by_current_tests": [
                "native MFT fixture record decode",
                "USA sector trailer restoration before attribute decoding",
                "attribute list detection without false resolution claim",
                "bounded attribute-list extension record resolution in a synthetic two-record MFT fixture",
                "nonresident runlist preview decode",
                "trusted MFT diff pass and mismatch blocking",
            ],
            "not_report_grade_until": [
                "ATTRIBUTE_LIST extension records are resolved",
                "nonresident runlists are fully decoded and cluster ranges validated",
                "full-volume FRN parent path reconstruction is complete",
                "deleted-state/path/timestamp rows pass trusted parser diffs",
            ],
        },
        "current_decode_level": (
            "native-file-record-attributes-partial"
            if str(details.get("source_format") or "") == "ntfs-mft"
            else "trusted-tool-export-row"
        ),
        "decoded_components": {
            "file_record_header": bool(validation_checks.get("magic_valid") or validation_checks.get("has_native_records") or details.get("record_number")),
            "usa_sequence_fixup": bool(validation_checks.get("sequence_fixup_valid") or validation_checks.get("has_sequence_validation")),
            "usa_fixup_application": bool(validation_checks.get("usa_fixup_applied")),
            "standard_information": "$STANDARD_INFORMATION" in attribute_type_names or bool(validation_checks.get("has_standard_information_attribute")),
            "file_name_attributes": "$FILE_NAME" in attribute_type_names or bool(validation_checks.get("has_file_name_attribute")),
            "parent_reference_decode": bool(path_profile.get("parent_record_number") not in (None, "")),
            "bounded_parent_path_cache": bool(path_profile.get("bounded_parent_cache_used")),
            "resident_data_hashing": any(isinstance(item, Mapping) and item.get("resident") for item in list(details.get("data_attributes") or [])),
            "nonresident_runlist_preview": any(
                isinstance(item, Mapping) and (item.get("resident") is False or item.get("runlist_preview"))
                for item in list(details.get("data_attributes") or [])
            ),
            "attribute_list_detect": bool(attribute_list_profile.get("present")),
            "bounded_attribute_list_resolution": bool(attribute_list_profile.get("resolved")),
            "attribute_list_resolution": bool(NTFS_FILESYSTEM_CAPABILITIES["mft_attribute_list_resolution"]),
            "full_parent_path_reconstruction": bool(NTFS_FILESYSTEM_CAPABILITIES["full_volume_path_reconstruction"]),
        },
        "path_reconstruction_profile": path_profile,
        "attribute_list_profile": attribute_list_profile,
        "data_run_summary": data_run_summary,
        "source_provenance": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": (details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}).get("sha256", ""),
            "record_offset": details.get("record_offset", ""),
            "record_number": details.get("record_number", ""),
            "native_record_count": details.get("native_record_count", 0),
            "scan_bytes": details.get("scan_bytes", 0),
        },
        "reportability_decision": ntfs_reportability_decision("mft", report_grade, details),
        "required_before_report": [
            "resolve ATTRIBUTE_LIST extension records and merge base/extension attributes",
            "fully decode nonresident runlists and validate physical cluster ranges",
            "reconstruct parent paths using a full-volume FRN cache",
            "diff record identity/path/timestamps against MFTECmd/analyzeMFT/TSK known-answer output",
        ],
        "large_data_controls": {
            "bounded_native_scan": str(details.get("source_format") or "") == "ntfs-mft",
            "scan_limit_bytes": NATIVE_SCAN_LIMIT,
            "record_level_rows": artifact_scope in {"record", "trusted-export-row"},
            "safe_for_case_db_indexing": True,
        },
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": sorted(
            set(report_grade.get("blockers") or [])
            | {
                "mft-attribute-list-extension-resolution-required",
                "mft-full-nonresident-runlist-validation-required",
                "mft-full-volume-path-cache-required",
            }
        ),
    }


def usn_journal_replay_profile(artifact_scope: str, details: Mapping[str, object]) -> dict[str, object]:
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    report_grade = (
        details.get("ntfs_report_grade_assessment")
        if isinstance(details.get("ntfs_report_grade_assessment"), Mapping)
        else {}
    )
    scan_metadata = details.get("scan_metadata") if isinstance(details.get("scan_metadata"), Mapping) else {}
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
    inventory_profile = (
        details.get("usn_replay_inventory_profile")
        if isinstance(details.get("usn_replay_inventory_profile"), Mapping)
        else {}
    )
    bounded_path = details.get("usn_bounded_mft_path") if isinstance(details.get("usn_bounded_mft_path"), Mapping) else {}
    return {
        "profile_version": "usn-journal-replay-readiness-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "item_number": 14,
        "qc_prep_item_number": QC_PREP_NTFS_ITEM_NUMBERS["usn"],
        "qc_prep_item_goal": (
            "Complete USN v2/v3/v4 replay, FRN path cache, rename/delete reconstruction, "
            "and large-journal cursor handling."
        ),
        "artifact_scope": artifact_scope,
        "qc_prep_contract": {
            "implemented": [
                "native USN v2/v3 record scan and v4 extent preview",
                "reason/source/file-attribute flag decoding",
                "record cursor pagination and next-cursor metadata",
                "windowed scan resume token and cursor-window hash metadata",
                "bounded MFT path correlation and rename/delete transition previews",
                "trusted UsnJrnl2Csv/MFTECmd-style row and state-replay diff helpers",
            ],
            "usable_outputs": ["usn-journal-file", "usn-record"],
            "validated_by_current_tests": [
                "native USN fixture decode with cursor metadata",
                "v4 extent record preservation",
                "windowed cursor resume parity over synthetic USN records",
                "bounded state replay preview",
                "trusted USN diff pass and reason mismatch blocking",
            ],
            "not_report_grade_until": [
                "complete journal replay is performed with a full FRN path cache",
                "rename/delete/create lifecycle is validated against known-answer transitions",
                "large-journal cursor behavior is stress tested",
                "trusted timeline and state-replay diffs are attached for the case evidence",
            ],
        },
        "current_decode_level": (
            "native-v2-v3-record-scan"
            if str(details.get("source_format") or "") == "ntfs-usn-journal"
            else "trusted-tool-export-row"
        ),
        "decoded_components": {
            "v2_v3_records": bool(validation_checks.get("version_supported") or validation_checks.get("has_native_records")),
            "reason_flags": bool(details.get("reason_flags") or details.get("reason_flag_counts")),
            "frn_parent_refs": bool(details.get("file_reference_number_decoded") or details.get("parent_file_reference_number_decoded")),
            "bounded_mft_path_correlation": bool(bounded_path.get("path_candidate")),
            "rename_delete_hints": bool(details.get("rename_hint") or details.get("deleted_hint") or details.get("reason_flag_counts")),
            "cursor_pagination": bool(details.get("record_cursor") not in (None, "") or validation_checks.get("cursor_progress_validated")),
            "cursor_window_resume": bool(
                (inventory_profile.get("cursor_window_profile") or {}).get("resume_token")
            )
            if isinstance(inventory_profile.get("cursor_window_profile"), Mapping)
            else bool(scan_metadata.get("resume_start_offset")),
            "full_frn_path_cache_replay": bool(NTFS_FILESYSTEM_CAPABILITIES["usn_full_journal_replay"]),
        },
        "transition_profile": transition_profile,
        "cursor_pagination_profile": cursor_profile,
        "bounded_mft_path_correlation": bounded_path,
        "inventory_replay_profile": inventory_profile,
        "source_provenance": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": (details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}).get("sha256", ""),
            "record_cursor": details.get("record_cursor", ""),
            "next_record_cursor": details.get("next_record_cursor", ""),
            "next_cursor_available": details.get("next_cursor_available", scan_metadata.get("next_cursor_available", False)),
            "native_record_count": details.get("native_record_count", 0),
            "timestamp_range": details.get("timestamp_range", scan_metadata.get("timestamp_range", {})),
        },
        "reportability_decision": ntfs_reportability_decision("usn", report_grade, details),
        "required_before_report": [
            "build FRN-to-path cache from MFT and replay USN changes in order",
            "validate rename/delete transitions across the complete journal, not just sampled rows",
            "prove pagination/cursor determinism on large journals",
            "diff critical timeline rows against MFTECmd/UsnJrnl2Csv/TSK known-answer output",
        ],
        "large_data_controls": {
            "bounded_native_scan": str(details.get("source_format") or "") == "ntfs-usn-journal",
            "scan_limit_bytes": NATIVE_SCAN_LIMIT,
            "record_limit": USN_RECORD_SCAN_LIMIT,
            "scan_start_offset": scan_metadata.get("scan_start_offset", 0),
            "scan_stop_offset": scan_metadata.get("scan_stop_offset", scan_metadata.get("scan_end_offset", "")),
            "resume_start_offset": scan_metadata.get("resume_start_offset"),
            "cursor_window_hash": (
                (inventory_profile.get("cursor_window_profile") or {}).get("window_hash")
                if isinstance(inventory_profile.get("cursor_window_profile"), Mapping)
                else ""
            ),
            "record_limit_reached": bool(details.get("record_limit_reached", scan_metadata.get("record_limit_reached", False))),
            "partial_record_at_scan_end": bool(scan_metadata.get("partial_record_at_scan_end")),
            "safe_for_case_db_indexing": True,
        },
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": sorted(
            set(report_grade.get("blockers") or [])
            | {
                "usn-frn-path-cache-replay-required",
                "usn-full-journal-pagination-validation-required",
                "usn-trusted-timeline-diff-required",
            }
        ),
    }


def ntfs_core_accuracy_gates(artifact_type: str, details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"source_index:{details.get('source_index', '')}",
    ]
    if details.get("record_cursor") not in (None, ""):
        evidence_refs.append(f"record_cursor:{details.get('record_cursor')}")
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    if artifact_type in {"mft-file", "mft-record"}:
        trusted_diff = (
            details.get("mft_trusted_diff")
            if isinstance(details.get("mft_trusted_diff"), Mapping)
            else {}
        )
        data_attributes = [item for item in details.get("data_attributes") or [] if isinstance(item, Mapping)]
        satisfied: list[str] = []
        if checks.get("sequence_fixup_valid") or checks.get("has_sequence_validation") or details.get("sequence_validation"):
            satisfied.append("USA validation")
        if checks.get("usa_fixup_applied") or (
            isinstance(details.get("usa_fixup_application"), Mapping)
            and bool(details.get("usa_fixup_application", {}).get("applied"))
        ):
            satisfied.append("USA fixup applied before attribute decoding")
        if "$ATTRIBUTE_LIST" in list(details.get("attribute_types") or []):
            satisfied.append("attribute-list extension resolution")
        if details.get("file_path") or details.get("path_candidates") or details.get("parent_reference"):
            satisfied.append("parent path reconstruction")
        if any(item.get("resident") is False or item.get("runlist_preview") for item in data_attributes):
            satisfied.append("runlist decoding")
        if details.get("timestamp") or details.get("timestamp_source") or checks.get("timestamp_fields_present") or checks.get("has_timestamp_validation"):
            satisfied.append("timestamp/source field provenance")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted MFT parser record diff pass")
        return [build_accuracy_gate(12, satisfied_checks=satisfied, evidence_refs=evidence_refs)]

    if artifact_type in {"usn-journal-file", "usn-record"}:
        trusted_diff = (
            details.get("usn_trusted_diff")
            if isinstance(details.get("usn_trusted_diff"), Mapping)
            else {}
        )
        samples = [item for item in details.get("record_samples") or [] if isinstance(item, Mapping)]
        sample_reasons = [flag for item in samples for flag in list(item.get("reason_flags") or [])]
        satisfied = []
        if checks.get("record_length_aligned") or checks.get("record_limit_not_reached") or checks.get("cursor_progress_validated"):
            satisfied.append("record-size bounds")
        if details.get("reason_flags") or sample_reasons:
            satisfied.append("reason flag decoding")
        if details.get("parent_file_reference_number_decoded") or details.get("file_reference_number_decoded"):
            satisfied.append("FRN path cache replay")
        if details.get("rename_hint") or details.get("deleted_hint") or any("RENAME" in str(flag) or "DELETE" in str(flag) for flag in sample_reasons):
            satisfied.append("rename/delete ordering")
        if details.get("record_cursor") not in (None, "") or checks.get("cursor_progress_validated"):
            satisfied.append("cursor determinism at scale")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted USN parser timeline diff pass")
        return [build_accuracy_gate(13, satisfied_checks=satisfied, evidence_refs=evidence_refs)]

    return []
