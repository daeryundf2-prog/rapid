"""Accuracy gates, citation profile, depth manifest and reportability of LNK rows."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.forensic_accuracy import build_accuracy_gate
from .constants import (
    LNK_HEADER_SIZE,
    MAX_LNK_EXTRA_DATA_BLOCKS,
    MAX_LNK_SHELL_ITEMS,
    PARSER_VERSION,
    QC_PREP_LNK_CONTRACT,
    QC_PREP_LNK_GOAL,
    QC_PREP_LNK_ITEM,
)
from .values import recent_stable_sha256


def lnk_core_accuracy_gates(details: dict[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    link_info = details.get("link_info") if isinstance(details.get("link_info"), dict) else {}
    tracker_data = details.get("tracker_data") if isinstance(details.get("tracker_data"), dict) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), dict) else {}
    trusted_diff = (
        details.get("lnk_trusted_diff")
        if isinstance(details.get("lnk_trusted_diff"), Mapping)
        else {}
    )
    evidence_refs = [f"source_path:{details.get('source_path', '')}"]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    satisfied: list[str] = []
    if checks.get("has_valid_header") and details.get("link_flag_names") is not None:
        satisfied.append("header flag consistency")
    if details.get("target_path") or details.get("working_dir") or details.get("command_line_arguments"):
        satisfied.append("target/working-dir/arguments extraction")
    if link_info.get("local_base_path") or link_info.get("common_path_suffix"):
        satisfied.append("drive/network metadata")
    if tracker_data:
        satisfied.append("tracker GUID validation")
    if details.get("property_store_blocks") or checks.get("has_property_store_data_block"):
        satisfied.append("property-store block provenance")
    if details.get("target_created_at") or details.get("target_accessed_at") or details.get("target_modified_at"):
        satisfied.append("timestamp/source field provenance")
    if details.get("lnk_target_context_citation_profile"):
        satisfied.append("target context citation profile")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted LNK parser diff pass")
    return [build_accuracy_gate(17, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def lnk_target_context_citation_profile(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    link_info = details.get("link_info") if isinstance(details.get("link_info"), Mapping) else {}
    tracker = details.get("tracker_data") if isinstance(details.get("tracker_data"), Mapping) else {}
    validation_checks = (
        details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    )
    report_grade = (
        details.get("recent_report_grade_assessment")
        if isinstance(details.get("recent_report_grade_assessment"), Mapping)
        else {}
    )
    extra_blocks = [item for item in details.get("extra_data_blocks") or [] if isinstance(item, Mapping)]
    property_blocks = [item for item in details.get("property_store_blocks") or [] if isinstance(item, Mapping)]
    target_context = {
        "target_path": str(details.get("target_path") or ""),
        "working_dir": str(details.get("working_dir") or ""),
        "relative_path": str(details.get("relative_path") or ""),
        "command_line_arguments": str(details.get("command_line_arguments") or ""),
        "icon_location": str(details.get("icon_location") or ""),
        "target_created_at": str(details.get("target_created_at") or ""),
        "target_accessed_at": str(details.get("target_accessed_at") or ""),
        "target_modified_at": str(details.get("target_modified_at") or ""),
        "target_file_size": int(details.get("target_file_size") or 0),
        "tracker_machine_id": str(tracker.get("machine_id") or ""),
    }
    header_fields = [
        {"field": "header_size", "structure": "ShellLinkHeader", "offset": 0x00, "size": 4, "value": int(details.get("lnk_header_size") or 0)},
        {"field": "link_clsid", "structure": "ShellLinkHeader", "offset": 0x04, "size": 16, "value": "validated"},
        {"field": "link_flags", "structure": "ShellLinkHeader", "offset": 0x14, "size": 4, "value": int(details.get("link_flags") or 0)},
        {"field": "file_attributes", "structure": "ShellLinkHeader", "offset": 0x18, "size": 4, "value": int(details.get("file_attributes") or 0)},
        {"field": "target_created_at", "structure": "ShellLinkHeader", "offset": 0x1C, "size": 8, "value": target_context["target_created_at"]},
        {"field": "target_accessed_at", "structure": "ShellLinkHeader", "offset": 0x24, "size": 8, "value": target_context["target_accessed_at"]},
        {"field": "target_modified_at", "structure": "ShellLinkHeader", "offset": 0x2C, "size": 8, "value": target_context["target_modified_at"]},
        {"field": "target_file_size", "structure": "ShellLinkHeader", "offset": 0x34, "size": 4, "value": target_context["target_file_size"]},
        {"field": "show_command", "structure": "ShellLinkHeader", "offset": 0x3C, "size": 4, "value": int(details.get("show_command") or 0)},
        {"field": "hot_key", "structure": "ShellLinkHeader", "offset": 0x40, "size": 2, "value": int(details.get("hot_key") or 0)},
    ]
    target_structure = (
        "EnvironmentVariableDataBlock"
        if details.get("target_path_source") == "extra-data:environment-variable"
        else "LinkInfo/StringData/embedded path"
    )
    string_fields = [
        {"field": "target_path", "structure": target_structure, "value": target_context["target_path"]},
        {"field": "working_dir", "structure": "StringData", "value": target_context["working_dir"]},
        {"field": "relative_path", "structure": "StringData", "value": target_context["relative_path"]},
        {"field": "command_line_arguments", "structure": "StringData", "value": target_context["command_line_arguments"]},
        {"field": "icon_location", "structure": "StringData", "value": target_context["icon_location"]},
    ]
    field_sources = header_fields + [item for item in string_fields if item["value"] not in ("", None)]
    if tracker:
        field_sources.append(
            {
                "field": "tracker_machine_id",
                "structure": "TrackerDataBlock",
                "block_offset": next(
                    (int(block.get("offset") or 0) for block in extra_blocks if block.get("type") == "TrackerDataBlock"),
                    0,
                ),
                "value": target_context["tracker_machine_id"],
            }
        )
    profile_payload = {
        "profile_version": "lnk-target-context-citation-profile-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 17,
        "gap_id": "#17",
        "qc_prep_item_number": QC_PREP_LNK_ITEM,
        "qc_prep_item_goal": QC_PREP_LNK_GOAL,
        "source": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "entry_name": str(details.get("entry_name") or ""),
            "source_format": "lnk-shell-link",
        },
        "source_viewer_locator": {
            "viewer": "lnk-shell-link",
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "header_offset": 0,
            "header_size": LNK_HEADER_SIZE,
            "string_data_end_offset": int(details.get("string_data_offset") or 0),
            "extra_data_block_count": len(extra_blocks),
        },
        "target_context": {
            **target_context,
            "target_identity_hash": recent_stable_sha256(target_context),
        },
        "field_sources": field_sources,
        "link_info_bounds": {
            "parse_status": str(link_info.get("parse_status") or "not-present"),
            "offset": int(str(link_info.get("offset") or "0")),
            "size": int(str(link_info.get("size") or "0")),
            "header_size": int(str(link_info.get("header_size") or "0")),
            "local_base_path_offset": int(str(link_info.get("local_base_path_offset") or "0")),
            "common_path_suffix_offset": int(str(link_info.get("common_path_suffix_offset") or "0")),
        },
        "extra_data_bounds": [
            {
                "index": int(block.get("index") or 0),
                "offset": int(block.get("offset") or 0),
                "size": int(block.get("size") or 0),
                "signature": str(block.get("signature") or ""),
                "type": str(block.get("type") or ""),
                "parse_status": str(block.get("parse_status") or ""),
            }
            for block in extra_blocks
        ],
        "tracker_context": {
            "present": bool(tracker),
            "parse_status": str(tracker.get("parse_status") or ""),
            "machine_id": str(tracker.get("machine_id") or ""),
            "droid_file_identifier": str(tracker.get("droid_file_identifier") or ""),
            "birth_droid_file_identifier": str(tracker.get("birth_droid_file_identifier") or ""),
            "validation_status": str(tracker.get("validation_status") or ""),
        },
        "property_store_review": {
            "block_count": len(property_blocks),
            "embedded_path_count": sum(len(block.get("embedded_paths") or []) for block in property_blocks),
            "string_candidate_count": sum(len(block.get("string_candidates") or []) for block in property_blocks),
            "guid_candidate_count": sum(len(block.get("guid_candidates") or []) for block in property_blocks),
            "candidate_profile_hash": recent_stable_sha256(
                [
                    {
                        "embedded_paths": list(block.get("embedded_paths") or []),
                        "strings": list(block.get("string_candidates") or []),
                        "guids": list(block.get("guid_candidates") or []),
                    }
                    for block in property_blocks
                ]
            ),
            "reportability": "review-only",
        },
        "validation_summary": {
            "passed_check_ids": sorted(str(key).replace("_", "-") for key, value in validation_checks.items() if bool(value)),
            "failed_check_ids": sorted(str(key).replace("_", "-") for key, value in validation_checks.items() if not bool(value)),
            "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        },
        "reportability_decision": lnk_reportability_decision(report_grade, details),
    }
    # Keep the displayed locator path, but do not let a temp mount/root path make
    # the stable citation hash change for identical shortcut bytes.
    hash_payload = dict(profile_payload)
    hash_payload["source"] = {**profile_payload["source"], "source_path": ""}
    hash_payload["source_viewer_locator"] = {
        **profile_payload["source_viewer_locator"],
        "source_path": "",
    }
    profile_payload["profile_sha256"] = recent_stable_sha256(hash_payload)
    return profile_payload


def lnk_metadata_depth_manifest(details: Mapping[str, object]) -> dict[str, object]:
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    report_grade = (
        details.get("recent_report_grade_assessment")
        if isinstance(details.get("recent_report_grade_assessment"), Mapping)
        else {}
    )
    reportability = lnk_reportability_decision(report_grade, details)
    link_info = details.get("link_info") if isinstance(details.get("link_info"), Mapping) else {}
    shell_items = details.get("shell_item_metadata") if isinstance(details.get("shell_item_metadata"), Mapping) else {}
    tracker = details.get("tracker_data") if isinstance(details.get("tracker_data"), Mapping) else {}
    validation_checks = (
        details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    )
    target_context_profile = (
        details.get("lnk_target_context_citation_profile")
        if isinstance(details.get("lnk_target_context_citation_profile"), Mapping)
        else {}
    )
    extra_blocks = [item for item in details.get("extra_data_blocks") or [] if isinstance(item, Mapping)]
    property_blocks = [item for item in details.get("property_store_blocks") or [] if isinstance(item, Mapping)]
    manifest_payload = {
        "manifest_version": "lnk-metadata-depth-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 17,
        "gap_id": "#17",
        "qc_prep_item_number": QC_PREP_LNK_ITEM,
        "qc_prep_item_goal": QC_PREP_LNK_GOAL,
        "qc_prep_contract": dict(QC_PREP_LNK_CONTRACT),
        "artifact_type": str(details.get("artifact_type") or "recent-shortcut"),
        "source": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "entry_name": str(details.get("entry_name") or ""),
            "source_format": "lnk-shell-link",
        },
        "row_identity": {
            "target_path": str(details.get("target_path") or ""),
            "working_dir": str(details.get("working_dir") or ""),
            "relative_path": str(details.get("relative_path") or ""),
            "command_line_arguments": str(details.get("command_line_arguments") or ""),
            "icon_location": str(details.get("icon_location") or ""),
            "tracker_machine_id": str(tracker.get("machine_id") or ""),
            "identity_hash": recent_stable_sha256(
                {
                    "target_path": str(details.get("target_path") or ""),
                    "working_dir": str(details.get("working_dir") or ""),
                    "arguments": str(details.get("command_line_arguments") or ""),
                    "tracker_machine_id": str(tracker.get("machine_id") or ""),
                }
            ),
        },
        "header_validation": {
            "parse_status": str(details.get("lnk_parse_status") or ""),
            "header_size": int(details.get("lnk_header_size") or 0),
            "clsid_validated": str(details.get("lnk_parse_status") or "") == "parsed",
            "link_flags_raw": int(details.get("link_flags") or 0),
            "link_flag_names": list(details.get("link_flag_names") or []),
            "file_attributes_raw": int(details.get("file_attributes") or 0),
            "file_attribute_names": list(details.get("file_attribute_names") or []),
        },
        "target_and_string_data": {
            "target_path": str(details.get("target_path") or ""),
            "embedded_paths": list(details.get("embedded_paths") or [])[:50],
            "description": str(details.get("description") or ""),
            "relative_path": str(details.get("relative_path") or ""),
            "working_dir": str(details.get("working_dir") or ""),
            "command_line_arguments": str(details.get("command_line_arguments") or ""),
            "icon_location": str(details.get("icon_location") or ""),
            "target_created_at": str(details.get("target_created_at") or ""),
            "target_accessed_at": str(details.get("target_accessed_at") or ""),
            "target_modified_at": str(details.get("target_modified_at") or ""),
            "target_file_size": int(details.get("target_file_size") or 0),
            "string_data_offset": int(details.get("string_data_offset") or 0),
        },
        "linkinfo_and_shell_items": {
            "link_info_parse_status": str(link_info.get("parse_status") or "not-present"),
            "local_base_path": str(link_info.get("local_base_path") or ""),
            "common_path_suffix": str(link_info.get("common_path_suffix") or ""),
            "shell_item_parse_status": str(shell_items.get("parse_status") or ""),
            "shell_item_count": len(shell_items.get("items") or []),
            "full_shell_item_semantics_validated": False,
        },
        "extra_data": {
            "extra_data_block_count": len(extra_blocks),
            "extra_data_block_types": [str(item.get("type") or "") for item in extra_blocks],
            "has_tracker_data": bool(tracker),
            "tracker_parse_status": str(tracker.get("parse_status") or ""),
            "tracker_machine_id": str(tracker.get("machine_id") or ""),
            "tracker_guid_validation_status": str(tracker.get("validation_status") or ""),
            "property_store_block_count": len(property_blocks),
            "full_property_store_decode_available": bool(
                validation_checks.get("full_property_store_decode_available")
            ),
        },
        "target_context_citation_profile": {
            "profile_version": str(target_context_profile.get("profile_version") or ""),
            "profile_sha256": str(target_context_profile.get("profile_sha256") or ""),
            "field_source_count": len(target_context_profile.get("field_sources") or []),
            "extra_data_bound_count": len(target_context_profile.get("extra_data_bounds") or []),
            "viewer": (
                target_context_profile.get("source_viewer_locator", {}).get("viewer")
                if isinstance(target_context_profile.get("source_viewer_locator"), Mapping)
                else ""
            ),
        },
        "citation_refs": [
            {
                "kind": "lnk-source-file",
                "source_path": str(details.get("source_path") or ""),
                "source_sha256": str(hashes.get("sha256") or ""),
            },
            {
                "kind": "lnk-header",
                "header_size": int(details.get("lnk_header_size") or 0),
                "link_flags_raw": int(details.get("link_flags") or 0),
            },
            {
                "kind": "lnk-string-data",
                "string_data_offset": int(details.get("string_data_offset") or 0),
                "target_path": str(details.get("target_path") or ""),
            },
            {
                "kind": "lnk-link-info",
                "parse_status": str(link_info.get("parse_status") or "not-present"),
                "local_base_path": str(link_info.get("local_base_path") or ""),
            },
            {
                "kind": "lnk-extra-data",
                "extra_data_block_count": len(extra_blocks),
                "extra_data_block_types": [str(item.get("type") or "") for item in extra_blocks],
            },
            {
                "kind": "lnk-tracker",
                "machine_id": str(tracker.get("machine_id") or ""),
                "validation_status": str(tracker.get("validation_status") or ""),
            },
            {
                "kind": "lnk-target-context-profile",
                "profile_sha256": str(target_context_profile.get("profile_sha256") or ""),
                "target_identity_hash": (
                    target_context_profile.get("target_context", {}).get("target_identity_hash")
                    if isinstance(target_context_profile.get("target_context"), Mapping)
                    else ""
                ),
            },
        ],
        "reportability": {
            "allowed_use": reportability["allowed_use"],
            "decision": reportability["decision"],
            "report_grade_ready": bool(report_grade.get("report_grade_ready")),
            "commercial_grade_ready": False,
            "target_context_complete": False,
            "blockers": reportability["blockers"],
        },
        "required_before_commercial_grade": [
            "decode and validate full Shell Item and property-store semantics",
            "decode LinkInfo drive, volume, and network provider fields with trusted diff evidence",
            "validate TrackerDataBlock GUID and machine-id semantics against known-answer shortcuts",
            "attach LECmd or equivalent trusted parser record-level diff for critical shortcuts",
        ],
    }
    manifest_payload["manifest_sha256"] = recent_stable_sha256(manifest_payload)
    return manifest_payload


def lnk_analyst_review_profile(details: Mapping[str, object]) -> dict[str, object]:
    report_grade = (
        details.get("recent_report_grade_assessment")
        if isinstance(details.get("recent_report_grade_assessment"), Mapping)
        else {}
    )
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    tracker = details.get("tracker_data") if isinstance(details.get("tracker_data"), Mapping) else {}
    target_context_profile = (
        details.get("lnk_target_context_citation_profile")
        if isinstance(details.get("lnk_target_context_citation_profile"), Mapping)
        else {}
    )
    source_values = {
        "target_path": str(details.get("target_path") or ""),
        "working_dir": str(details.get("working_dir") or ""),
        "command_line_arguments": str(details.get("command_line_arguments") or ""),
        "tracker_machine_id": str(tracker.get("machine_id") or ""),
        "target_created_at": str(details.get("target_created_at") or ""),
        "target_modified_at": str(details.get("target_modified_at") or ""),
        "target_accessed_at": str(details.get("target_accessed_at") or ""),
    }
    failed_checks = sorted(str(key) for key, value in checks.items() if value is False)
    blockers = sorted(set(str(item) for item in report_grade.get("blockers", []) if str(item)))
    return {
        "profile_version": "lnk-analyst-review-profile-v1",
        "qc_prep_item_number": QC_PREP_LNK_ITEM,
        "qc_prep_item_goal": QC_PREP_LNK_GOAL,
        "artifact_type": str(details.get("artifact_type") or "recent-shortcut"),
        "severity": "medium",
        "summary": "Shell Link shortcut pivot with target path, LinkInfo/StringData, timestamps, and tracker context.",
        "evidence_interpretation": "shortcut target/context metadata; account, shell-item, and property-store semantics still need validation",
        "not_proof_of": ["file opened by a specific user without correlation", "complete Shell Item semantics", "complete PropertyStore metadata"],
        "analyst_questions": [
            "Does LECmd confirm the same target, working directory, arguments, timestamps, and tracker fields?",
            "Do MFT/USN/JumpList/ShellBags corroborate the target path and access timeline?",
            "Is the shortcut target local, removable, network, or cloud-backed, and is that provider context validated?",
        ],
        "primary_pivots": [
            "target_path",
            "working_dir",
            "command_line_arguments",
            "tracker_machine_id",
            "target_created_at",
            "target_modified_at",
            "target_accessed_at",
        ],
        "target_context_citation_profile_hash": str(target_context_profile.get("profile_sha256") or ""),
        "source_field_values": {key: value for key, value in source_values.items() if value not in ("", None, [], {})},
        "correlation_targets": ["MFT", "USN", "JumpList", "ShellBags", "Windows Search", "LECmd"],
        "risk_tags": ["shortcut-context", "lnk-validation-required"],
        "validation_required": True,
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "report_guidance": (
            "Use LNK rows as shortcut-context pivots. Final target-use or user-attribution claims require "
            "trusted parser diff and filesystem/recent-artifact correlation."
        ),
    }


def lnk_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("recent_validation_matrix") if isinstance(details.get("recent_validation_matrix"), list) else []
    report_grade = (
        details.get("recent_report_grade_assessment")
        if isinstance(details.get("recent_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    trusted_diff = (
        details.get("lnk_trusted_diff")
        if isinstance(details.get("lnk_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    target_context_profile = (
        details.get("lnk_target_context_citation_profile")
        if isinstance(details.get("lnk_target_context_citation_profile"), Mapping)
        else {}
    )
    reportability_decision = lnk_reportability_decision(report_grade, details)
    return {
        "batch_id": "commercial-uplift-016-020",
        "item_numbers": [17],
        "qc_prep_item_numbers": [QC_PREP_LNK_ITEM],
        "qc_prep_contracts": [dict(QC_PREP_LNK_CONTRACT)],
        "implementation_track": "native-parser-depth",
        "objective": "Expose Shell Link header, LinkInfo/StringData/ExtraData validation and remaining property-store blockers.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"target_path:{details.get('target_path', '')}",
            f"artifact_type:{details.get('artifact_type', '')}",
            f"target_context_profile_sha256:{target_context_profile.get('profile_sha256', '')}",
        ],
        "implemented_controls": {
            "target_context_citation_profile_present": bool(target_context_profile),
            "target_context_citation_profile_hash": str(target_context_profile.get("profile_sha256") or ""),
            "field_source_count": len(target_context_profile.get("field_sources") or []),
            "extra_data_bound_count": len(target_context_profile.get("extra_data_bounds") or []),
        },
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "lnk_trusted_diff": trusted_diff,
        "large_data_controls": {
            "bounded_extra_data_blocks": True,
            "max_extra_data_blocks": MAX_LNK_EXTRA_DATA_BLOCKS,
            "max_shell_items": MAX_LNK_SHELL_ITEMS,
            "target_context_citation_profile_present": bool(target_context_profile),
            "target_context_citation_profile_hash": str(target_context_profile.get("profile_sha256") or ""),
            "property_store_decode_required_for_commercial_claims": True,
        },
        "next_internal_step": "Finish Shell Item property store semantics and tracker/LinkInfo known-answer corpus validation.",
        "external_evidence_required": True,
    }


def lnk_reportability_decision(
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    blockers.add("lnk-shell-item-property-store-validation-required")
    blockers.add("lnk-tracker-and-linkinfo-cross-tool-diff-required")
    blockers.add("lnk-trusted-parser-diff-required")
    return {
        "profile_version": "lnk-reportability-decision-v1",
        "commercial_gap_id": "#17",
        "qc_prep_item_number": QC_PREP_LNK_ITEM,
        "qc_prep_item_goal": QC_PREP_LNK_GOAL,
        "qc_prep_contract": dict(QC_PREP_LNK_CONTRACT),
        "decision": "do-not-report-target-context-as-complete",
        "allowed_use": "shortcut-target-and-metadata-triage-pivot",
        "blockers": sorted(blockers),
        "required_before_report": [
            "Shell Item and property-store semantics validated",
            "LinkInfo drive/network provider fields decoded and diffed",
            "Tracker GUID and machine ID semantics verified",
            "LECmd or known-answer corpus attached for critical shortcuts",
        ],
    }
