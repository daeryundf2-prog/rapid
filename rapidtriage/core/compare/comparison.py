"""Two-file and baseline comparisons."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping, Sequence
from pathlib import Path

from .file_diff import (
    CONTENT_UNVERIFIED_STATUS,
    build_field_differences,
    build_summary,
    build_text_diff,
    compare_status,
    comparison_timestamp,
    describe_path,
)
from .policy import COMPARE_GAP_ID, COMPARE_NATIVE_CAPABILITIES, CompareError
from .review import build_compare_citation_manifest, build_compare_review_profile
from .validation import (
    build_compare_report_grade_validation_plan,
    compare_commercial_uplift_evidence,
    compare_core_accuracy_gates,
    compare_report_grade_assessment,
)


def compare_paths(
    left: Path,
    right: Path,
    *,
    left_label: str = "left",
    right_label: str = "right",
    hash_files: bool = True,
    include_text_diff: bool = True,
    max_text_bytes: int = 256 * 1024,
    diff_context: int = 3,
    selection_rationale: str = "",
    review_notes: Sequence[str] | None = None,
) -> dict[str, object]:
    left_path = left.expanduser().resolve()
    right_path = right.expanduser().resolve()
    left_record = describe_path(left_path, label=left_label, hash_files=hash_files)
    right_record = describe_path(right_path, label=right_label, hash_files=hash_files)

    fields = build_field_differences(left_record, right_record)
    status = compare_status(left_record, right_record)
    text_diff = (
        build_text_diff(left_path, right_path, left_label=left_label, right_label=right_label, max_text_bytes=max_text_bytes, context=diff_context)
        if include_text_diff and status in {"different", CONTENT_UNVERIFIED_STATUS}
        else {}
    )
    if status == CONTENT_UNVERIFIED_STATUS and isinstance(text_diff, Mapping) and text_diff.get("included"):
        # Equal lengths without hashes prove nothing; differing text lines do.
        status = "different"
    result = {
        "comparison_id": "compare-0001",
        "status": status,
        "timestamp": comparison_timestamp(left_record, right_record),
        "path": str(left_path),
        "left_path": str(left_path),
        "right_path": str(right_path),
        "summary": build_summary(left_record, right_record, status),
        "fields": fields,
        "diff": text_diff,
        "left": left_record,
        "right": right_record,
    }
    review_profile = build_compare_review_profile(
        results=[result],
        mode="pair",
        input_records=[left_record, right_record],
        selection_rationale=selection_rationale,
        review_notes=review_notes,
    )
    citation_manifest = build_compare_citation_manifest(
        results=[result],
        mode="pair",
        input_records=[left_record, right_record],
        review_profile=review_profile,
    )
    validation_plan = build_compare_report_grade_validation_plan(
        results=[result],
        mode="pair",
        review_profile=review_profile,
        citation_manifest=citation_manifest,
        trusted_diff=None,
    )
    report_grade = compare_report_grade_assessment(mode="pair", validation_plan=validation_plan)
    core_accuracy_gates = compare_core_accuracy_gates(
        results=[result],
        mode="pair",
        review_profile=review_profile,
        citation_manifest=citation_manifest,
        validation_plan=validation_plan,
    )
    return {
        "command": "compare",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "options": {
            "left_label": left_label,
            "right_label": right_label,
            "hash_files": hash_files,
            "include_text_diff": include_text_diff,
            "max_text_bytes": max_text_bytes,
            "diff_context": diff_context,
            "selection_rationale": selection_rationale,
            "review_note_count": int(review_profile.get("review_note_count") or 0),
        },
        "inputs": {
            "left": left_record,
            "right": right_record,
        },
        "summary": {
            "result_count": 1,
            "status_counts": {status: 1},
            "different_field_count": sum(1 for item in fields if item.get("status") == "different"),
            "text_diff_included": bool(text_diff.get("included")) if isinstance(text_diff, Mapping) else False,
            "review_queue_count": int(review_profile.get("review_queue_count") or 0),
            "selection_rationale_present": bool(review_profile.get("selection_rationale")),
            "review_note_count": int(review_profile.get("review_note_count") or 0),
            "compare_citation_manifest_hash": citation_manifest["manifest_hash"],
            "compare_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
            "source_viewer_locator_count": citation_manifest["source_viewer_locator_count"],
            "commercial_gap_ids": [COMPARE_GAP_ID],
            "commercial_grade_ready": False,
        },
        "compare_native_capabilities": dict(COMPARE_NATIVE_CAPABILITIES),
        "compare_review_profile": review_profile,
        "compare_citation_manifest": citation_manifest,
        "compare_report_grade_validation_plan": validation_plan,
        "compare_report_grade_assessment": report_grade,
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": compare_commercial_uplift_evidence(
            results=[result],
            mode="pair",
            report_grade=report_grade,
            core_accuracy_gates=core_accuracy_gates,
            max_text_bytes=max_text_bytes,
            diff_context=diff_context,
            review_profile=review_profile,
            citation_manifest=citation_manifest,
            validation_plan=validation_plan,
        ),
        "results": [result],
    }


def compare_many_paths(
    paths: Sequence[Path],
    *,
    labels: Sequence[str] | None = None,
    hash_files: bool = True,
    include_text_diff: bool = True,
    max_text_bytes: int = 256 * 1024,
    diff_context: int = 3,
    selection_rationale: str = "",
    review_notes: Sequence[str] | None = None,
) -> dict[str, object]:
    if len(paths) < 2:
        raise CompareError("compare requires at least two files")
    normalized_labels = list(labels or [])
    while len(normalized_labels) < len(paths):
        normalized_labels.append(f"item-{len(normalized_labels) + 1}")
    baseline = paths[0]
    comparisons = []
    status_counts: dict[str, int] = {}
    different_field_count = 0
    text_diff_count = 0
    input_records = []
    baseline_record = describe_path(baseline.expanduser().resolve(), label=normalized_labels[0], hash_files=hash_files)
    input_records.append(baseline_record)
    for index, path in enumerate(paths[1:], start=2):
        payload = compare_paths(
            baseline,
            path,
            left_label=normalized_labels[0],
            right_label=normalized_labels[index - 1],
            hash_files=hash_files,
            include_text_diff=include_text_diff,
            max_text_bytes=max_text_bytes,
            diff_context=diff_context,
            selection_rationale=selection_rationale,
            review_notes=review_notes,
        )
        result = dict(payload["results"][0])
        result["comparison_id"] = f"compare-{index - 1:04d}"
        result["baseline_index"] = 1
        result["comparison_index"] = index
        comparisons.append(result)
        status = str(result.get("status") or "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1
        different_field_count += sum(1 for item in result.get("fields", []) if isinstance(item, Mapping) and item.get("status") == "different")
        diff = result.get("diff") if isinstance(result.get("diff"), Mapping) else {}
        if diff.get("included"):
            text_diff_count += 1
        input_records.append(result["right"])
    review_profile = build_compare_review_profile(
        results=comparisons,
        mode="multi",
        input_records=input_records,
        selection_rationale=selection_rationale,
        review_notes=review_notes,
    )
    citation_manifest = build_compare_citation_manifest(
        results=comparisons,
        mode="multi",
        input_records=input_records,
        review_profile=review_profile,
    )
    validation_plan = build_compare_report_grade_validation_plan(
        results=comparisons,
        mode="multi",
        review_profile=review_profile,
        citation_manifest=citation_manifest,
        trusted_diff=None,
    )
    report_grade = compare_report_grade_assessment(mode="multi", validation_plan=validation_plan)
    core_accuracy_gates = compare_core_accuracy_gates(
        results=comparisons,
        mode="multi",
        review_profile=review_profile,
        citation_manifest=citation_manifest,
        validation_plan=validation_plan,
    )
    return {
        "command": "compare",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "options": {
            "mode": "multi",
            "baseline_label": normalized_labels[0],
            "labels": normalized_labels[: len(paths)],
            "hash_files": hash_files,
            "include_text_diff": include_text_diff,
            "max_text_bytes": max_text_bytes,
            "diff_context": diff_context,
            "selection_rationale": selection_rationale,
            "review_note_count": int(review_profile.get("review_note_count") or 0),
        },
        "inputs": {
            "baseline": baseline_record,
            "items": input_records,
        },
        "summary": {
            "result_count": len(comparisons),
            "input_count": len(paths),
            "status_counts": status_counts,
            "different_field_count": different_field_count,
            "text_diff_included": text_diff_count > 0,
            "text_diff_count": text_diff_count,
            "review_queue_count": int(review_profile.get("review_queue_count") or 0),
            "selection_rationale_present": bool(review_profile.get("selection_rationale")),
            "review_note_count": int(review_profile.get("review_note_count") or 0),
            "compare_citation_manifest_hash": citation_manifest["manifest_hash"],
            "compare_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
            "source_viewer_locator_count": citation_manifest["source_viewer_locator_count"],
            "commercial_gap_ids": [COMPARE_GAP_ID],
            "commercial_grade_ready": False,
        },
        "compare_native_capabilities": dict(COMPARE_NATIVE_CAPABILITIES),
        "compare_review_profile": review_profile,
        "compare_citation_manifest": citation_manifest,
        "compare_report_grade_validation_plan": validation_plan,
        "compare_report_grade_assessment": report_grade,
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": compare_commercial_uplift_evidence(
            results=comparisons,
            mode="multi",
            report_grade=report_grade,
            core_accuracy_gates=core_accuracy_gates,
            max_text_bytes=max_text_bytes,
            diff_context=diff_context,
            review_profile=review_profile,
            citation_manifest=citation_manifest,
            validation_plan=validation_plan,
        ),
        "results": comparisons,
    }
