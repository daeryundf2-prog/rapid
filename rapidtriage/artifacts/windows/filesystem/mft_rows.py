"""Artifact rows for a native $MFT and its FILE records."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.recovery import (
    CANDIDATE_KIND_DELETED_ENTRY,
    CANDIDATE_KIND_EXISTING,
    CANDIDATE_KIND_ORPHAN_RECORD,
    build_recovery_record,
)
from ..common import build_forensic_review
from .constants import (
    MFT_REPORT_GRADE_BLOCKERS,
    NATIVE_SCAN_LIMIT,
    NTFS_FILESYSTEM_CAPABILITIES,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .manifests import (
    mft_parser_depth_manifest,
    ntfs_record_source_viewer_locator,
    ntfs_report_citation_manifest,
)
from .mft_paths import mft_path_reconstruction_profile
from .mft_records import parse_mft_record_headers
from .mft_timestamps import mft_timestamp_stomping_analysis
from .review import (
    mft_full_parser_profile,
    ntfs_analyst_review_profile,
    ntfs_commercial_uplift_evidence,
    ntfs_core_accuracy_gates,
    ntfs_native_depth_readiness_profile,
    ntfs_report_grade_assessment,
    ntfs_validation_matrix,
)
from .source_files import file_hashes, read_prefix
from .values import (
    count_many,
    count_values,
    extract_path_candidates,
    extract_utf16_strings,
)


def build_mft_inventory_record(
    path: Path,
    *,
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord:
    resolved_source_hashes = dict(source_hashes) if source_hashes is not None else file_hashes(path)
    stat_result = path.stat()
    blob = read_prefix(path, NATIVE_SCAN_LIMIT)
    mft_records = parse_mft_record_headers(blob)
    strings = extract_utf16_strings(blob)
    path_candidates = extract_path_candidates(strings)
    validation_checks = {
        "has_native_records": bool(mft_records),
        "has_valid_record_headers": any(record.get("validation_status") == "valid" for record in mft_records),
        "has_sequence_validation": any((record.get("sequence_validation") or {}).get("status") for record in mft_records if isinstance(record.get("sequence_validation"), Mapping)),
        "has_timestamp_validation": any((record.get("timestamp_validation") or {}).get("status") for record in mft_records if isinstance(record.get("timestamp_validation"), Mapping)),
        "attribute_list_resolution_available": False,
        "full_nonresident_runlist_decode_available": False,
        "full_volume_path_reconstruction_available": False,
    }
    report_grade = ntfs_report_grade_assessment(
        ntfs_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#12"],
        blockers=MFT_REPORT_GRADE_BLOCKERS,
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="mft-file",
        path=str(path.resolve()),
        supported=False,
        details={
            "parser": "windows-mft-native-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-header-string-scan",
            "reportability": "inventory-only",
            "source_path": str(path.resolve()),
            "source_format": "ntfs-mft",
            "source_hashes": dict(resolved_source_hashes),
            "size": stat_result.st_size,
            "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
            "scan_bytes": len(blob),
            "native_record_count": len(mft_records),
            "recovery_candidate_inventory": {
                "schema": "candidate-kind-v1",
                "scope": "bounded-header-scan",
                "candidate_kind_counts": {
                    "existing": sum(1 for item in mft_records if item.get("in_use")),
                    "deleted-entry": sum(1 for item in mft_records if not item.get("in_use")),
                },
                "limitation": (
                    "Bounded scan only; orphan/partial-corrupt classification "
                    "requires per-record build_native_mft_record output."
                ),
            },
            "record_validation_counts": count_values(record.get("validation_status") for record in mft_records),
            "sequence_validation_counts": count_values(
                (record.get("sequence_validation") or {}).get("status")
                for record in mft_records
                if isinstance(record.get("sequence_validation"), Mapping)
            ),
            "timestamp_validation_counts": count_values(
                (record.get("timestamp_validation") or {}).get("status")
                for record in mft_records
                if isinstance(record.get("timestamp_validation"), Mapping)
            ),
            "native_attribute_type_counts": count_many(record.get("attribute_types") for record in mft_records),
            "record_header_samples": mft_records[:50],
            "extracted_string_count": len(strings),
            "path_candidates": path_candidates[:50],
            "recommended_parsers": ["MFTECmd", "analyzeMFT", "The Sleuth Kit/fls-icat"],
            "validation_required": True,
            "validation_checks": validation_checks,
            "core_accuracy_gates": ntfs_core_accuracy_gates(
                "mft-file",
                {
                    "source_path": str(path.resolve()),
                    "source_hashes": dict(resolved_source_hashes),
                    "record_header_samples": mft_records[:50],
                    "path_candidates": path_candidates[:50],
                    "validation_checks": validation_checks,
                },
            ),
            "ntfs_validation_matrix": ntfs_validation_matrix(validation_checks),
            "ntfs_report_grade_assessment": report_grade,
            "ntfs_native_capabilities": NTFS_FILESYSTEM_CAPABILITIES,
            "mft_full_parser_profile": mft_full_parser_profile(
                artifact_scope="inventory",
                details={
                    "source_path": str(path.resolve()),
                    "source_hashes": dict(resolved_source_hashes),
                    "native_record_count": len(mft_records),
                    "scan_bytes": len(blob),
                    "record_validation_counts": count_values(record.get("validation_status") for record in mft_records),
                    "native_attribute_type_counts": count_many(record.get("attribute_types") for record in mft_records),
                    "path_candidates": path_candidates[:50],
                    "validation_checks": validation_checks,
                    "ntfs_report_grade_assessment": report_grade,
                },
            ),
            "commercial_uplift_evidence": ntfs_commercial_uplift_evidence(
                "mft",
                {
                    "source_path": str(path.resolve()),
                    "source_hashes": dict(resolved_source_hashes),
                    "artifact_type": "mft-file",
                    "ntfs_validation_matrix": ntfs_validation_matrix(validation_checks),
                    "ntfs_report_grade_assessment": report_grade,
                    "native_record_count": len(mft_records),
                    "scan_bytes": len(blob),
                },
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "note": "Native $MFT is inventoried with bounded FILE record, attribute, timestamp, sequence-fixup, and string pivots; validate report findings with a dedicated parser.",
        },
    )


def mft_recovery_record(record: Mapping[str, object], file_path: str) -> dict[str, object]:
    """Classify a native MFT FILE record in the unified taxonomy.

    `in_use` maps to deleted-entry; a live record with no resolvable
    path maps to orphan-record; otherwise existing. Confidence stays
    medium/low because data-run decoding is not performed.
    """
    in_use = bool(record.get("in_use"))
    if not in_use:
        return build_recovery_record(
            CANDIDATE_KIND_DELETED_ENTRY,
            subtype="mft-file-record-not-in-use",
            confidence="medium",
            deletion_state="mft-record-not-in-use",
            source_record_id=record.get("record_number_candidate"),
            source_offset=record.get("record_offset"),
            limitation=(
                "The in-use flag marks this record as deleted metadata; "
                "content recovery requires data-run decoding, which is not "
                "report-grade validated."
            ),
        )
    if not file_path:
        return build_recovery_record(
            CANDIDATE_KIND_ORPHAN_RECORD,
            subtype="mft-file-record-path-unresolved",
            confidence="low",
            deletion_state="mft-parent-unresolved",
            source_record_id=record.get("record_number_candidate"),
            source_offset=record.get("record_offset"),
            limitation=(
                "Record is marked in-use but no file path could be resolved "
                "from FILE_NAME attributes or the bounded parent cache."
            ),
        )
    return build_recovery_record(
        CANDIDATE_KIND_EXISTING,
        confidence="high",
        deletion_state="allocated",
        source_record_id=record.get("record_number_candidate"),
        source_offset=record.get("record_offset"),
    )


def build_native_mft_record(
    path: Path,
    record: Mapping[str, object],
    index: int,
    bounded_path_cache: Mapping[int, Mapping[str, object]] | None = None,
    *,
    source_hashes: Mapping[str, str] | None = None,
    resolved_source_path: str = "",
) -> ArtifactRecord:
    resolved_source_hashes = dict(source_hashes) if source_hashes is not None else file_hashes(path)
    # WHY: Resolving the NTFS source once per record costs one lstat per path component
    # per record on every volume; the collector resolves it once and passes it down.
    source_path_text = resolved_source_path or str(path.resolve())
    path_candidates = list(record.get("path_candidates") or [])
    file_path = str(path_candidates[0]) if path_candidates else ""
    standard_information = record.get("standard_information") if isinstance(record.get("standard_information"), Mapping) else {}
    file_name_entries = list(record.get("file_name_entries") or [])
    primary_file_name = file_name_entries[0] if file_name_entries and isinstance(file_name_entries[0], Mapping) else {}
    timestamps = standard_information.get("timestamps") if isinstance(standard_information.get("timestamps"), Mapping) else {}
    timestamp = str(timestamps.get("modified_at") or timestamps.get("created_at") or "")
    timestamp_source = "$STANDARD_INFORMATION" if timestamp else "not_available_native_mft_attributes"
    parent_reference = primary_file_name.get("parent_reference_raw") if isinstance(primary_file_name, Mapping) else ""
    file_path = file_path or str(primary_file_name.get("file_name") or "")
    record_number_int = int(record.get("record_number_candidate") or 0)
    bounded_parent_path = dict((bounded_path_cache or {}).get(record_number_int) or {})
    if not file_path and bounded_parent_path.get("path"):
        file_path = str(bounded_parent_path.get("path"))
    timestamp_stomping = mft_timestamp_stomping_analysis(standard_information, file_name_entries)
    risk_flags = list(timestamp_stomping.get("risk_flags") or [])
    details = {
        "parser": "windows-mft-native",
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-file-record-attributes-partial",
        "reportability": "triage",
        "source_path": source_path_text,
        "source_format": "ntfs-mft",
        "source_hashes": dict(resolved_source_hashes),
        "source_index": index,
        "artifact_family": "mft",
        "record_number": str(record.get("record_number_candidate", "")),
        "record_number_source": str(record.get("record_number_source") or ""),
        "record_number_header": record.get("record_number_header"),
        "record_number_header_mismatch": bool(record.get("record_number_header_mismatch")),
        "record_number_trusted": record.get("record_number_trusted") is not False,
        "record_geometry_status": str(record.get("record_geometry_status") or ""),
        "record_geometry_issues": list(record.get("record_geometry_issues") or []),
        "parent_reference": str(parent_reference or ""),
        "parent_reference_decoded": dict(primary_file_name.get("parent_reference") or {})
        if isinstance(primary_file_name.get("parent_reference"), Mapping)
        else {},
        "file_path": file_path,
        "path_candidates": path_candidates[:10],
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "deleted_hint": not bool(record.get("in_use")),
        "recovery": mft_recovery_record(record, file_path),
        "sequence_number": record.get("sequence_number", 0),
        "hard_link_count": record.get("hard_link_count", 0),
        "first_attribute_offset": record.get("first_attribute_offset", 0),
        "flags": record.get("flags", 0),
        "in_use": bool(record.get("in_use")),
        "directory": bool(record.get("directory")),
        "used_size": record.get("used_size", 0),
        "allocated_size": record.get("allocated_size", 0),
        "base_file_reference": record.get("base_file_reference", 0),
        "record_offset": record.get("record_offset", 0),
        "sequence_validation": dict(record.get("sequence_validation") or {}),
        "usa_fixup_application": dict(record.get("usa_fixup_application") or {}),
        "attribute_count": record.get("attribute_count", 0),
        "attribute_types": list(record.get("attribute_types") or []),
        "attribute_type_counts": count_values(record.get("attribute_types") or []),
        "attributes": list(record.get("attributes") or [])[:25],
        "attribute_list_entries": list(record.get("attribute_list_entries") or [])[:25],
        "standard_information": dict(standard_information),
        "file_name_entries": file_name_entries[:10],
        "data_attributes": list(record.get("data_attributes") or [])[:10],
        "timestamp_validation": dict(record.get("timestamp_validation") or {}),
        "timestamp_stomping_analysis": timestamp_stomping,
        "time_stomping_suspected": bool(timestamp_stomping.get("suspected")),
        "risk_flags": risk_flags,
        "validation_status": str(record.get("validation_status") or "unknown"),
        "validation_warnings": list(record.get("validation_warnings") or []),
        "validation_checks": dict(record.get("validation_checks") or {}),
        "core_accuracy_gates": ntfs_core_accuracy_gates(
            "mft-record",
            {
                "source_path": source_path_text,
                "source_hashes": dict(resolved_source_hashes),
                "source_index": index,
                "file_path": file_path,
                "parent_reference": str(parent_reference or ""),
                "timestamp": timestamp,
                "timestamp_source": timestamp_source,
                "sequence_validation": dict(record.get("sequence_validation") or {}),
                "usa_fixup_application": dict(record.get("usa_fixup_application") or {}),
                "attribute_types": list(record.get("attribute_types") or []),
                "attribute_list_entries": list(record.get("attribute_list_entries") or [])[:25],
                "data_attributes": list(record.get("data_attributes") or [])[:10],
                "file_name_entries": file_name_entries[:10],
                "validation_checks": dict(record.get("validation_checks") or {}),
            },
        ),
        "parser_confidence": record.get("parser_confidence", 0.0),
        "mft_record_evidence": mft_record_evidence(record, file_path),
        "mft_bounded_parent_path": bounded_parent_path,
        "mft_path_reconstruction_profile": mft_path_reconstruction_profile(record, file_path, bounded_parent_path),
        "mft_attribute_list_profile": mft_attribute_list_profile(record),
        "mft_data_run_summary": mft_data_run_summary(record),
        "evidence_strength": "ntfs-mft-native-attribute-metadata",
        "validation_required": True,
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "bounded-native-mft-scan-not-full-volume-validated",
            "attribute-list-extension-record-resolution-not-implemented",
            "nonresident-data-run-decoding-not-report-grade-validated",
        ],
        "validation_guidance": "Native MFT rows decode bounded FILE record headers, common attributes, FILETIME fields, and update-sequence fixup metadata for triage. Validate parent paths, attribute-list extension records, data runs, and critical timestamps with MFTECmd/analyzeMFT or another dedicated parser before final testimony.",
        "raw": dict(record),
        "raw_preview": json.dumps(record, ensure_ascii=False, sort_keys=True)[:2000],
    }
    details["ntfs_validation_matrix"] = ntfs_validation_matrix(details["validation_checks"])
    details["ntfs_report_grade_assessment"] = ntfs_report_grade_assessment(
        details["ntfs_validation_matrix"],
        validation_required=True,
        gap_ids=["#12"],
        blockers=MFT_REPORT_GRADE_BLOCKERS,
    )
    details["ntfs_report_citation_manifest"] = ntfs_report_citation_manifest("mft", details)
    details["ntfs_report_citation_manifest_hash"] = details["ntfs_report_citation_manifest"]["manifest_sha256"]
    details["source_viewer_locator"] = ntfs_record_source_viewer_locator("mft", details)
    details["ntfs_record_locator_profile"] = details["source_viewer_locator"]
    details["ntfs_native_capabilities"] = NTFS_FILESYSTEM_CAPABILITIES
    details["mft_full_parser_profile"] = mft_full_parser_profile("record", details)
    details["mft_parser_depth_manifest"] = mft_parser_depth_manifest(details)
    details["mft_parser_depth_manifest_hash"] = details["mft_parser_depth_manifest"]["manifest_sha256"]
    details["ntfs_native_depth_readiness_profile"] = ntfs_native_depth_readiness_profile("mft", "record", details)
    details["commercial_grade_blockers"] = details["ntfs_report_grade_assessment"]["blockers"]
    details["commercial_uplift_evidence"] = ntfs_commercial_uplift_evidence("mft", details)
    details["ntfs_analyst_review_profile"] = ntfs_analyst_review_profile("mft", "record", details)
    details["forensic_review"] = build_forensic_review(
        gap_id="#12",
        artifact_goal="$MFT native FILE record evidence",
        primary_evidence=[
            f"record={details['record_number']}" if details.get("record_number") else "",
            f"path={details['file_path']}" if details.get("file_path") else "",
            f"timestamp={details['timestamp']}" if details.get("timestamp") else "",
            f"attributes={details['attribute_count']}",
        ],
        validation_required=True,
        report_grade_assessment=details["ntfs_report_grade_assessment"],
        commercial_grade_ready=False,
        caveats=[
            "Attribute-list extension resolution is not complete.",
            "Full-volume parent path reconstruction is not validated.",
        ],
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="mft-record",
        path=source_path_text,
        supported=True,
        details=details,
    )


def mft_record_evidence(record: Mapping[str, object], file_path: str) -> dict[str, object]:
    attributes = list(record.get("attributes") or [])
    standard_information = record.get("standard_information") if isinstance(record.get("standard_information"), Mapping) else {}
    file_name_entries = list(record.get("file_name_entries") or [])
    attribute_list_entries = list(record.get("attribute_list_entries") or [])
    data_attributes = list(record.get("data_attributes") or [])
    resident_hashes = [
        dict(item.get("resident_data_hashes") or {})
        for item in data_attributes
        if isinstance(item, Mapping) and item.get("resident_data_hashes")
    ]
    nonresident_previews = [
        list(item.get("runlist_preview") or [])
        for item in data_attributes
        if isinstance(item, Mapping) and not bool(item.get("resident"))
    ]
    nonresident_runlist_evidence = [
        {
            "runlist_decode_status": str(item.get("runlist_decode_status") or ""),
            "runlist_warning_count": int(item.get("runlist_warning_count") or 0),
            "run_count": len(list(item.get("runlist_preview") or [])),
            "runs": list(item.get("runlist_preview") or [])[:10],
            "preview_bytes": int(item.get("runlist_preview_bytes") or 0),
            "consumed_bytes": int(item.get("runlist_consumed_bytes") or 0),
            "terminator_offset": item.get("runlist_terminator_offset"),
        }
        for item in data_attributes
        if isinstance(item, Mapping) and not bool(item.get("resident"))
    ]
    sequence_validation = record.get("sequence_validation") if isinstance(record.get("sequence_validation"), Mapping) else {}
    usa_fixup_application = (
        record.get("usa_fixup_application")
        if isinstance(record.get("usa_fixup_application"), Mapping)
        else {}
    )
    timestamp_validation = record.get("timestamp_validation") if isinstance(record.get("timestamp_validation"), Mapping) else {}
    validation_checks = record.get("validation_checks") if isinstance(record.get("validation_checks"), Mapping) else {}
    return {
        "record_identity": {
            "record_number": record.get("record_number_candidate", ""),
            "sequence_number": record.get("sequence_number", 0),
            "base_file_reference": record.get("base_file_reference", 0),
            "record_offset": record.get("record_offset", 0),
        },
        "path_evidence": {
            "primary_path": file_path,
            "file_name_entry_count": len(file_name_entries),
            "parent_reference_decoded": dict(file_name_entries[0].get("parent_reference") or {})
            if file_name_entries and isinstance(file_name_entries[0], Mapping)
            else {},
        },
        "state_evidence": {
            "in_use": bool(record.get("in_use")),
            "deleted_hint": not bool(record.get("in_use")),
            "directory": bool(record.get("directory")),
            "hard_link_count": record.get("hard_link_count", 0),
        },
        "attribute_evidence": {
            "attribute_count": len(attributes),
            "attribute_types": list(record.get("attribute_types") or []),
            "standard_information_present": bool(standard_information),
            "file_name_attribute_count": len(file_name_entries),
            "attribute_list_entry_count": len(attribute_list_entries),
            "attribute_list_evidence": attribute_list_entries[:10],
            "data_attribute_count": len(data_attributes),
            "resident_data_hashes": resident_hashes,
            "nonresident_runlist_preview_count": sum(1 for item in nonresident_previews if item),
            "nonresident_runlist_evidence": nonresident_runlist_evidence,
        },
        "validation_evidence": {
            "record_validation_status": record.get("validation_status", "unknown"),
            "sequence_fixup_status": sequence_validation.get("status", ""),
            "usa_fixup_application_status": usa_fixup_application.get("status", ""),
            "usa_fixup_applied": bool(usa_fixup_application.get("applied")),
            "usa_restored_sector_trailer_count": usa_fixup_application.get("restored_sector_trailer_count", 0),
            "timestamp_validation_status": timestamp_validation.get("status", ""),
            "critical_checks_passed": [
                key
                for key in (
                    "magic_valid",
                    "sequence_fixup_valid",
                    "usa_fixup_applied",
                    "has_standard_information_attribute",
                    "has_file_name_attribute",
                    "timestamp_fields_present",
                )
                if bool(validation_checks.get(key))
            ],
            "validation_warnings": list(record.get("validation_warnings") or []),
        },
        "report_limitations": [
            "attribute-list extension records are not resolved",
            "full-volume parent path reconstruction is not validated",
            "nonresident data run decoding is preview-only",
        ],
    }


def mft_attribute_list_profile(record: Mapping[str, object]) -> dict[str, object]:
    attribute_types = list(record.get("attribute_types") or [])
    entries = [item for item in record.get("attribute_list_entries") or [] if isinstance(item, Mapping)]
    present = "$ATTRIBUTE_LIST" in attribute_types or bool(entries)
    bounded_resolution = (
        record.get("attribute_list_resolution")
        if isinstance(record.get("attribute_list_resolution"), Mapping)
        else {}
    )
    resolution_status = str(
        bounded_resolution.get("resolution_status")
        or ("extension-record-resolution-not-implemented" if present else "not-present-in-record")
    )
    resolved = resolution_status == "all-resolved-bounded-scan"
    blockers = set(str(item) for item in bounded_resolution.get("blockers") or [])
    if present:
        blockers.update(
            {
                "mft-attribute-list-trusted-diff-required",
                "mft-full-volume-attribute-list-resolution-required",
            }
        )
    if present and not resolved:
        blockers.add("mft-attribute-list-extension-record-resolution-required")
    return {
        "profile_version": "mft-attribute-list-v1",
        "present": present,
        "entry_count": len(entries),
        "entries": entries[:25],
        "resolved": resolved,
        "resolution_status": resolution_status,
        "bounded_resolution_profile": dict(bounded_resolution),
        "resolved_entry_count": int(bounded_resolution.get("resolved_entry_count") or 0),
        "unresolved_entry_count": int(bounded_resolution.get("unresolved_entry_count") or 0),
        "trusted_diff_required": bool(present),
        "extension_record_references": [
            dict(item.get("extension_reference_decoded") or {})
            for item in entries
            if item.get("extension_reference_decoded")
        ][:25],
        "commercial_grade_ready": False,
        "blockers": sorted(blockers),
    }


def mft_data_run_summary(record: Mapping[str, object]) -> dict[str, object]:
    data_attributes = [item for item in record.get("data_attributes") or [] if isinstance(item, Mapping)]
    nonresident = [item for item in data_attributes if item.get("resident") is False]
    decoded_runs: list[Mapping[str, object]] = []
    warning_count = 0
    for item in nonresident:
        runs = [run for run in item.get("runlist_preview") or [] if isinstance(run, Mapping)]
        decoded_runs.extend(runs)
        warning_count += int(item.get("runlist_warning_count") or 0)
    first_lcn = next((run.get("absolute_lcn") for run in decoded_runs if run.get("absolute_lcn") is not None), None)
    return {
        "profile_version": "mft-data-run-summary-v1",
        "data_attribute_count": len(data_attributes),
        "nonresident_data_attribute_count": len(nonresident),
        "resident_data_attribute_count": len(data_attributes) - len(nonresident),
        "preview_run_count": len(decoded_runs),
        "sparse_preview_run_count": sum(1 for run in decoded_runs if bool(run.get("sparse"))),
        "preview_cluster_count": sum(int(run.get("cluster_count") or 0) for run in decoded_runs),
        "first_preview_lcn": first_lcn,
        "decode_statuses": count_values(str(item.get("runlist_decode_status") or "") for item in nonresident),
        "warning_count": warning_count,
        "preview_limited": bool(nonresident),
        "commercial_grade_ready": False,
        "blockers": ["mft-full-nonresident-runlist-validation-required"] if nonresident else [],
    }
