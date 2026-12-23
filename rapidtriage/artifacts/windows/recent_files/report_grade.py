"""Validation matrix and report-grade assessment shared by LNK and Jump List rows."""

from __future__ import annotations

from collections.abc import Sequence


def recent_validation_matrix(checks: dict[str, object]) -> list[dict[str, object]]:
    labels = {
        "has_valid_header": ("LNK valid header", "critical"),
        "has_target_path": ("Target path", "high"),
        "has_timestamps": ("LNK timestamps", "medium"),
        "has_link_info": ("LinkInfo", "medium"),
        "has_shell_item_idlist": ("Shell item IDList", "medium"),
        "has_tracker_data": ("TrackerDataBlock", "medium"),
        "has_property_store_data_block": ("PropertyStoreDataBlock candidate provenance", "medium"),
        "full_property_store_decode_available": ("Full property store decode", "critical"),
        "is_ole_compound": ("OLE compound file", "high"),
        "ole_streams_recovered": ("OLE streams recovered", "medium"),
        "embedded_lnk_destinations_recovered": ("Embedded LNK destinations", "high"),
        "has_destlist_stream": ("DestList stream", "high"),
        "destlist_candidate_decoding_available": ("DestList candidate decoding", "medium"),
        "unlinked_destlist_entry_candidate_count": ("Unlinked DestList entry candidates", "medium"),
        "deleted_or_unlinked_entry_review_available": ("Deleted/unlinked entry review candidates", "medium"),
        "destlist_report_grade": ("DestList report-grade decode", "critical"),
        "requires_external_validation": ("External validation", "critical"),
    }
    matrix: list[dict[str, object]] = []
    for key, value in checks.items():
        if key in {
            "extra_data_block_count",
            "unlinked_destlist_entry_candidate_count",
            "deleted_or_unlinked_entry_review_available",
        }:
            continue
        label, severity = labels.get(key, (key.replace("_", " "), "medium"))
        negative_requirement = key.startswith("requires_")
        passed = bool(value)
        if isinstance(value, int):
            passed = value > 0
        if negative_requirement:
            passed = not bool(value)
        matrix.append({"id": key.replace("_", "-"), "label": label, "passed": passed, "severity": severity, "detail": value})
    return matrix


def recent_report_grade_assessment(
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
        all_blockers.add("recent-files-validation-required")
    return {
        "report_grade_ready": False,
        "status": "validation-required" if failed else "triage-checks-passed-report-grade-blocked",
        "blockers": sorted(all_blockers),
        "validated_strengths": [str(item.get("id")) for item in validation_matrix if item.get("passed")],
        "commercial_gap_ids": gap_ids,
        "next_validation_step": "Validate JumpList DestList semantics, deleted entries, account context, and Shell Link property stores with known-answer corpus before report-grade use.",
    }
