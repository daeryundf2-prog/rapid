"""Two-file and baseline comparisons."""

from __future__ import annotations

import datetime as dt
from collections import Counter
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
    result = _compare_records(
        left_record,
        right_record,
        include_text_diff=include_text_diff,
        max_text_bytes=max_text_bytes,
        diff_context=diff_context,
    )
    return _reviewed_payload(
        [result],
        mode="pair",
        input_records=[left_record, right_record],
        inputs={"left": left_record, "right": right_record},
        options={
            "left_label": left_label,
            "right_label": right_label,
            "hash_files": hash_files,
            "include_text_diff": include_text_diff,
        },
        summary={
            "result_count": 1,
            "status_counts": {result["status"]: 1},
            "different_field_count": _different_field_count(result),
            "text_diff_included": bool(result["diff"].get("included")),
        },
        max_text_bytes=max_text_bytes,
        diff_context=diff_context,
        selection_rationale=selection_rationale,
        review_notes=review_notes,
    )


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
    baseline_record = describe_path(paths[0].expanduser().resolve(), label=normalized_labels[0], hash_files=hash_files)
    input_records = [baseline_record]
    comparisons = []
    for index, path in enumerate(paths[1:], start=2):
        record = describe_path(path.expanduser().resolve(), label=normalized_labels[index - 1], hash_files=hash_files)
        input_records.append(record)
        comparisons.append(
            {
                **_compare_records(
                    baseline_record,
                    record,
                    include_text_diff=include_text_diff,
                    max_text_bytes=max_text_bytes,
                    diff_context=diff_context,
                ),
                "comparison_id": f"compare-{index - 1:04d}",
                "baseline_index": 1,
                "comparison_index": index,
            }
        )
    text_diff_count = sum(1 for result in comparisons if result["diff"].get("included"))
    return _reviewed_payload(
        comparisons,
        mode="multi",
        input_records=input_records,
        inputs={"baseline": baseline_record, "items": input_records},
        options={
            "mode": "multi",
            "baseline_label": normalized_labels[0],
            "labels": normalized_labels[: len(paths)],
            "hash_files": hash_files,
            "include_text_diff": include_text_diff,
        },
        summary={
            "result_count": len(comparisons),
            "input_count": len(paths),
            "status_counts": dict(Counter(result["status"] for result in comparisons)),
            "different_field_count": sum(_different_field_count(result) for result in comparisons),
            "text_diff_included": text_diff_count > 0,
            "text_diff_count": text_diff_count,
        },
        max_text_bytes=max_text_bytes,
        diff_context=diff_context,
        selection_rationale=selection_rationale,
        review_notes=review_notes,
    )


def _compare_records(
    left: Mapping[str, object],
    right: Mapping[str, object],
    *,
    include_text_diff: bool,
    max_text_bytes: int,
    diff_context: int,
) -> dict[str, object]:
    """One comparison row of two described files."""
    fields = build_field_differences(left, right)
    status = compare_status(left, right)
    text_diff: dict[str, object] = {}
    if include_text_diff and status in {"different", CONTENT_UNVERIFIED_STATUS}:
        text_diff = build_text_diff(
            Path(str(left["path"])),
            Path(str(right["path"])),
            left_label=str(left["label"]),
            right_label=str(right["label"]),
            max_text_bytes=max_text_bytes,
            context=diff_context,
        )
    if status == CONTENT_UNVERIFIED_STATUS and text_diff.get("included"):
        # Equal lengths without hashes prove nothing; differing text lines do.
        status = "different"
    return {
        "comparison_id": "compare-0001",
        "status": status,
        "timestamp": comparison_timestamp(left, right),
        "path": left["path"],
        "left_path": left["path"],
        "right_path": right["path"],
        "summary": build_summary(left, right, status),
        "fields": fields,
        "diff": text_diff,
        "left": left,
        "right": right,
    }


def _different_field_count(result: Mapping[str, object]) -> int:
    return sum(1 for item in result["fields"] if item["status"] == "different")


def _reviewed_payload(
    results: Sequence[Mapping[str, object]],
    *,
    mode: str,
    input_records: Sequence[Mapping[str, object]],
    inputs: Mapping[str, object],
    options: Mapping[str, object],
    summary: Mapping[str, object],
    max_text_bytes: int,
    diff_context: int,
    selection_rationale: str,
    review_notes: Sequence[str] | None,
) -> dict[str, object]:
    """The compare payload: ``results`` with their review, citation and validation evidence."""
    review_profile = build_compare_review_profile(
        results=results,
        mode=mode,
        input_records=input_records,
        selection_rationale=selection_rationale,
        review_notes=review_notes,
    )
    citation_manifest = build_compare_citation_manifest(
        results=results,
        mode=mode,
        input_records=input_records,
        review_profile=review_profile,
    )
    validation_plan = build_compare_report_grade_validation_plan(
        results=results,
        mode=mode,
        review_profile=review_profile,
        citation_manifest=citation_manifest,
        trusted_diff=None,
    )
    report_grade = compare_report_grade_assessment(mode=mode, validation_plan=validation_plan)
    core_accuracy_gates = compare_core_accuracy_gates(
        results=results,
        mode=mode,
        review_profile=review_profile,
        citation_manifest=citation_manifest,
        validation_plan=validation_plan,
    )
    return {
        "command": "compare",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "options": {
            **options,
            "max_text_bytes": max_text_bytes,
            "diff_context": diff_context,
            "selection_rationale": selection_rationale,
            "review_note_count": review_profile["review_note_count"],
        },
        "inputs": inputs,
        "summary": {
            **summary,
            "review_queue_count": review_profile["review_queue_count"],
            "selection_rationale_present": bool(selection_rationale),
            "review_note_count": review_profile["review_note_count"],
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
            results=results,
            mode=mode,
            report_grade=report_grade,
            core_accuracy_gates=core_accuracy_gates,
            max_text_bytes=max_text_bytes,
            diff_context=diff_context,
            review_profile=review_profile,
            citation_manifest=citation_manifest,
            validation_plan=validation_plan,
        ),
        "results": results,
    }
