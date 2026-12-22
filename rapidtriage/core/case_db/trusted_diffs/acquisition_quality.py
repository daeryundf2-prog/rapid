"""Acquisition metadata, timezone, clock skew and contamination gates and trusted diffs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ...forensic_accuracy import build_accuracy_gate
from ..constants import (
    ACQUISITION_METADATA_TRUSTED_DIFF_BLOCKER_96,
    ACQUISITION_QUALITY_TRUSTED_TOOLS,
    CLOCK_SKEW_ANALYSIS_GAP_ID,
    CLOCK_SKEW_TRUSTED_DIFF_BLOCKER_98,
    CONTAMINATION_WARNING_TRUSTED_DIFF_BLOCKER_99,
    EVIDENCE_CONTAMINATION_WARNING_GAP_ID,
    TIMEZONE_NORMALIZATION_GAP_ID,
    TIMEZONE_VALIDATION_TRUSTED_DIFF_BLOCKER_97,
    WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID,
)
from .comparison import (
    acquisition_quality_trusted_diff_result,
    build_acquisition_quality_mismatches,
    missing_acquisition_quality_trusted_diff,
)


def missing_acquisition_metadata_trusted_diff() -> dict[str, object]:
    return missing_acquisition_quality_trusted_diff(
        WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID,
        ACQUISITION_METADATA_TRUSTED_DIFF_BLOCKER_96,
        trusted_tool="signed-acquisition-handoff",
    )


def missing_timezone_validation_trusted_diff() -> dict[str, object]:
    return missing_acquisition_quality_trusted_diff(
        TIMEZONE_NORMALIZATION_GAP_ID,
        TIMEZONE_VALIDATION_TRUSTED_DIFF_BLOCKER_97,
        trusted_tool="timezone-normalization-matrix",
    )


def missing_clock_skew_trusted_diff() -> dict[str, object]:
    return missing_acquisition_quality_trusted_diff(
        CLOCK_SKEW_ANALYSIS_GAP_ID,
        CLOCK_SKEW_TRUSTED_DIFF_BLOCKER_98,
        trusted_tool="clock-skew-baseline",
    )


def missing_contamination_warning_trusted_diff() -> dict[str, object]:
    return missing_acquisition_quality_trusted_diff(
        EVIDENCE_CONTAMINATION_WARNING_GAP_ID,
        CONTAMINATION_WARNING_TRUSTED_DIFF_BLOCKER_99,
        trusted_tool="contamination-checklist",
    )


def build_acquisition_metadata_trusted_diff(
    rapid_record: Mapping[str, object],
    trusted_record: Mapping[str, object],
    *,
    trusted_tool: str = "signed-acquisition-handoff",
) -> dict[str, object]:
    compared_fields = [
        "records",
        "missing_required_fields",
        "acquisition_metadata_handoff_manifest_hash",
        "acquisition_field_completion_matrix_hash",
    ]
    mismatches = build_acquisition_quality_mismatches(rapid_record, trusted_record, compared_fields)
    return acquisition_quality_trusted_diff_result(
        status="pass" if not mismatches and trusted_tool in ACQUISITION_QUALITY_TRUSTED_TOOLS else "fail",
        gap_id=WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID,
        blocker=ACQUISITION_METADATA_TRUSTED_DIFF_BLOCKER_96,
        trusted_tool=trusted_tool,
        compared_fields=compared_fields,
        mismatches=mismatches,
    )


def build_timezone_validation_trusted_diff(
    rapid_validation: Mapping[str, object],
    trusted_validation: Mapping[str, object],
    *,
    trusted_tool: str = "timezone-normalization-matrix",
) -> dict[str, object]:
    compared_fields = [
        "summary",
        "samples",
        "timezone_normalization_manifest_hash",
        "parser_assumption_matrix_hash",
        "time_semantics_manifest_hash",
    ]
    mismatches = build_acquisition_quality_mismatches(rapid_validation, trusted_validation, compared_fields)
    return acquisition_quality_trusted_diff_result(
        status="pass" if not mismatches and trusted_tool in ACQUISITION_QUALITY_TRUSTED_TOOLS else "fail",
        gap_id=TIMEZONE_NORMALIZATION_GAP_ID,
        blocker=TIMEZONE_VALIDATION_TRUSTED_DIFF_BLOCKER_97,
        trusted_tool=trusted_tool,
        compared_fields=compared_fields,
        mismatches=mismatches,
    )


def build_clock_skew_trusted_diff(
    rapid_analysis: Mapping[str, object],
    trusted_analysis: Mapping[str, object],
    *,
    trusted_tool: str = "clock-skew-baseline",
) -> dict[str, object]:
    compared_fields = ["summary", "warnings", "clock_skew_baseline_manifest_hash", "clock_skew_range_matrix_hash"]
    mismatches = build_acquisition_quality_mismatches(rapid_analysis, trusted_analysis, compared_fields)
    return acquisition_quality_trusted_diff_result(
        status="pass" if not mismatches and trusted_tool in ACQUISITION_QUALITY_TRUSTED_TOOLS else "fail",
        gap_id=CLOCK_SKEW_ANALYSIS_GAP_ID,
        blocker=CLOCK_SKEW_TRUSTED_DIFF_BLOCKER_98,
        trusted_tool=trusted_tool,
        compared_fields=compared_fields,
        mismatches=mismatches,
    )


def build_contamination_warning_trusted_diff(
    rapid_warnings: Mapping[str, object],
    trusted_warnings: Mapping[str, object],
    *,
    trusted_tool: str = "contamination-checklist",
) -> dict[str, object]:
    compared_fields = [
        "summary",
        "warnings",
        "contamination_checklist_manifest_hash",
        "warning_review_matrix_hash",
        "contamination_acquisition_context_manifest_hash",
    ]
    mismatches = build_acquisition_quality_mismatches(rapid_warnings, trusted_warnings, compared_fields)
    return acquisition_quality_trusted_diff_result(
        status="pass" if not mismatches and trusted_tool in ACQUISITION_QUALITY_TRUSTED_TOOLS else "fail",
        gap_id=EVIDENCE_CONTAMINATION_WARNING_GAP_ID,
        blocker=CONTAMINATION_WARNING_TRUSTED_DIFF_BLOCKER_99,
        trusted_tool=trusted_tool,
        compared_fields=compared_fields,
        mismatches=mismatches,
    )


def acquisition_metadata_core_accuracy_gates(
    *,
    records: Sequence[Mapping[str, object]],
    missing_required_fields: Sequence[str],
    handoff_manifest: Mapping[str, object] | None = None,
    input_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["missing required fields listed", "submission readiness flag emitted"]
    if any(record.get("operator") or record.get("source_identifier") for record in records):
        satisfied.append("operator/source metadata recorded")
    if any(record.get("write_blocker") for record in records):
        satisfied.append("write-blocker field recorded")
    if any(record.get("whole_source_sha256") for record in records):
        satisfied.append("whole-source hash field recorded")
    if records and all(record.get("acquisition_metadata_row_hash") for record in records):
        satisfied.append("acquisition metadata row hashes emitted")
    if handoff_manifest and handoff_manifest.get("evidence_source_row_hashes"):
        satisfied.append("evidence source row hashes emitted")
    if handoff_manifest and handoff_manifest.get("manifest_hash"):
        satisfied.append("acquisition handoff manifest hash emitted")
    if handoff_manifest and handoff_manifest.get("field_completion_matrix_hash"):
        satisfied.append("acquisition field completion matrix hash emitted")
    if input_manifest and input_manifest.get("manifest_hash"):
        satisfied.append("acquisition metadata input manifest hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        satisfied.append("acquisition metadata report-grade validation plan")
    if report_grade_validation_plan and report_grade_validation_plan.get("ready_slot_count"):
        satisfied.append("acquisition metadata report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted acquisition handoff diff pass")
    return [
        build_accuracy_gate(
            96,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"record_count:{len(records)}",
                f"missing_required_field_count:{len(missing_required_fields)}",
                f"acquisition_metadata_handoff_manifest_hash:{(handoff_manifest or {}).get('manifest_hash', '')}",
                f"acquisition_field_completion_matrix_hash:{(handoff_manifest or {}).get('field_completion_matrix_hash', '')}",
                f"acquisition_metadata_input_manifest_hash:{(input_manifest or {}).get('manifest_hash', '')}",
                f"acquisition_metadata_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_hash', '')}",
            ],
        )
    ]


def timezone_validation_core_accuracy_gates(
    *,
    event_count: int,
    missing_timezone_count: int,
    samples: Sequence[Mapping[str, object]],
    timezone_manifest: Mapping[str, object] | None = None,
    time_semantics_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "event timezone inventory emitted",
        "missing timezone count emitted",
        "timestamp samples preserved",
        "UTC assumption disclosed",
        "review-required flag emitted",
    ]
    if samples and all(sample.get("timezone_sample_row_hash") for sample in samples):
        satisfied.append("timezone sample row hashes emitted")
    if timezone_manifest and timezone_manifest.get("manifest_hash"):
        satisfied.append("timezone normalization manifest hash emitted")
    if timezone_manifest and timezone_manifest.get("parser_assumption_matrix_hash"):
        satisfied.append("parser assumption matrix hash emitted")
    if time_semantics_manifest and time_semantics_manifest.get("manifest_hash"):
        satisfied.append("time semantics manifest hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        satisfied.append("timezone report-grade validation plan")
    if report_grade_validation_plan and report_grade_validation_plan.get("ready_slot_count"):
        satisfied.append("timezone report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted timezone normalization matrix diff pass")
    return [
        build_accuracy_gate(
            97,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"event_count:{event_count}",
                f"missing_timezone_count:{missing_timezone_count}",
                f"sample_count:{len(samples)}",
                f"timezone_normalization_manifest_hash:{(timezone_manifest or {}).get('manifest_hash', '')}",
                f"parser_assumption_matrix_hash:{(timezone_manifest or {}).get('parser_assumption_matrix_hash', '')}",
                f"time_semantics_manifest_hash:{(time_semantics_manifest or {}).get('manifest_hash', '')}",
                f"timezone_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_hash', '')}",
            ],
        )
    ]


def clock_skew_core_accuracy_gates(
    *,
    parsed_timestamp_count: int,
    warnings: Sequence[Mapping[str, object]],
    earliest: str,
    latest: str,
    clock_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "parsed timestamp range emitted",
        "skew warning records emitted",
        "warning count summarized",
        "baseline requirement disclosed",
        "heuristic limitation emitted",
    ]
    if warnings and all(warning.get("clock_skew_warning_row_hash") for warning in warnings):
        satisfied.append("clock-skew warning row hashes emitted")
    if clock_manifest and clock_manifest.get("manifest_hash"):
        satisfied.append("clock-skew baseline manifest hash emitted")
    if clock_manifest and clock_manifest.get("clock_skew_range_matrix_hash"):
        satisfied.append("clock skew range matrix hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        satisfied.append("clock skew report-grade validation plan")
    if report_grade_validation_plan and report_grade_validation_plan.get("ready_slot_count"):
        satisfied.append("clock skew report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted clock-skew baseline diff pass")
    return [
        build_accuracy_gate(
            98,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"parsed_timestamp_count:{parsed_timestamp_count}",
                f"warning_count:{len(warnings)}",
                f"earliest:{earliest}",
                f"latest:{latest}",
                f"clock_skew_baseline_manifest_hash:{(clock_manifest or {}).get('manifest_hash', '')}",
                f"clock_skew_range_matrix_hash:{(clock_manifest or {}).get('clock_skew_range_matrix_hash', '')}",
                f"clock_skew_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_hash', '')}",
            ],
        )
    ]


def contamination_warning_core_accuracy_gates(
    *,
    warnings: Sequence[Mapping[str, object]],
    contamination_manifest: Mapping[str, object] | None = None,
    acquisition_context_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "contamination warning records emitted",
        "warning count summarized",
        "output-under-evidence checks emitted",
        "write-blocker integration limitation emitted",
        "review-required flag emitted",
    ]
    if warnings and all(warning.get("contamination_warning_row_hash") for warning in warnings):
        satisfied.append("contamination warning row hashes emitted")
    if contamination_manifest and contamination_manifest.get("manifest_hash"):
        satisfied.append("contamination checklist manifest hash emitted")
    if contamination_manifest and contamination_manifest.get("warning_review_matrix_hash"):
        satisfied.append("contamination warning review matrix hash emitted")
    if acquisition_context_manifest and acquisition_context_manifest.get("manifest_hash"):
        satisfied.append("contamination acquisition context manifest hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        satisfied.append("contamination report-grade validation plan")
    if report_grade_validation_plan and report_grade_validation_plan.get("ready_slot_count"):
        satisfied.append("contamination report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted contamination checklist diff pass")
    return [
        build_accuracy_gate(
            99,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"warning_count:{len(warnings)}",
                f"contamination_checklist_manifest_hash:{(contamination_manifest or {}).get('manifest_hash', '')}",
                f"warning_review_matrix_hash:{(contamination_manifest or {}).get('warning_review_matrix_hash', '')}",
                f"contamination_acquisition_context_manifest_hash:{(acquisition_context_manifest or {}).get('manifest_hash', '')}",
                f"contamination_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_hash', '')}",
            ],
        )
    ]
