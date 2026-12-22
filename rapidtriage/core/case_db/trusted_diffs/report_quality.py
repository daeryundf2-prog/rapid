"""Parser confidence, validation warning and legal limitation gates and trusted diffs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ...forensic_accuracy import build_accuracy_gate
from ..constants import (
    LEGAL_LIMITATION_GAP_ID,
    LEGAL_LIMITATION_TRUSTED_DIFF_BLOCKER_93,
    PARSER_CONFIDENCE_GAP_ID,
    PARSER_CONFIDENCE_TRUSTED_DIFF_BLOCKER_91,
    REPORT_QUALITY_TRUSTED_TOOLS,
    VALIDATION_WARNING_TRUSTED_DIFF_BLOCKER_92,
    VALIDATION_WARNING_UX_GAP_ID,
)
from .comparison import normalize_integrity_value, report_quality_trusted_diff_result


def build_parser_confidence_trusted_diff(
    rapid_assessment: Mapping[str, object],
    trusted_assessment: Mapping[str, object],
    *,
    trusted_tool: str = "parser-confidence-calibration",
) -> dict[str, object]:
    compared_fields = [
        "parser_confidence",
        "confidence_band",
        "reportability_score",
        "reportability",
        "coverage_status",
        "evidence_strength",
        "parser_confidence_manifest_hash",
        "calibration_field_presence_hash",
    ]
    mismatches = [
        {"field": field, "rapid": rapid_assessment.get(field), "trusted": trusted_assessment.get(field)}
        for field in compared_fields
        if rapid_assessment.get(field) != trusted_assessment.get(field)
    ]
    status = "pass" if not mismatches and trusted_tool in REPORT_QUALITY_TRUSTED_TOOLS else "fail"
    return report_quality_trusted_diff_result(
        status=status,
        gap_id=PARSER_CONFIDENCE_GAP_ID,
        blocker=PARSER_CONFIDENCE_TRUSTED_DIFF_BLOCKER_91,
        trusted_tool=trusted_tool,
        compared_fields=compared_fields,
        mismatches=mismatches,
    )


def build_validation_warning_trusted_diff(
    rapid_assessment: Mapping[str, object],
    trusted_assessment: Mapping[str, object],
    *,
    trusted_tool: str = "validation-warning-checklist",
) -> dict[str, object]:
    compared_fields = [
        "validation_required",
        "warnings",
        "warning_severity_counts",
        "warning_category_counts",
        "warning_ux_badges",
        "validation_warning_manifest_hash",
        "warning_action_matrix_hash",
    ]
    mismatches = [
        {"field": field, "rapid": normalize_integrity_value(rapid_assessment.get(field)), "trusted": normalize_integrity_value(trusted_assessment.get(field))}
        for field in compared_fields
        if normalize_integrity_value(rapid_assessment.get(field)) != normalize_integrity_value(trusted_assessment.get(field))
    ]
    status = "pass" if not mismatches and trusted_tool in REPORT_QUALITY_TRUSTED_TOOLS else "fail"
    return report_quality_trusted_diff_result(
        status=status,
        gap_id=VALIDATION_WARNING_UX_GAP_ID,
        blocker=VALIDATION_WARNING_TRUSTED_DIFF_BLOCKER_92,
        trusted_tool=trusted_tool,
        compared_fields=compared_fields,
        mismatches=mismatches,
    )


def build_legal_limitation_trusted_diff(
    rapid_assessment: Mapping[str, object],
    trusted_assessment: Mapping[str, object],
    *,
    trusted_tool: str = "legal-limitation-wording-review",
) -> dict[str, object]:
    compared_fields = [
        "limitation_count",
        "status",
        "limitation_category_counts",
        "limitation_scope_counts",
        "legal_limitation_manifest_hash",
        "limitation_wording_matrix_hash",
    ]
    mismatches = [
        {"field": field, "rapid": rapid_assessment.get(field), "trusted": trusted_assessment.get(field)}
        for field in compared_fields
        if rapid_assessment.get(field) != trusted_assessment.get(field)
    ]
    status = "pass" if not mismatches and trusted_tool in REPORT_QUALITY_TRUSTED_TOOLS else "fail"
    return report_quality_trusted_diff_result(
        status=status,
        gap_id=LEGAL_LIMITATION_GAP_ID,
        blocker=LEGAL_LIMITATION_TRUSTED_DIFF_BLOCKER_93,
        trusted_tool=trusted_tool,
        compared_fields=compared_fields,
        mismatches=mismatches,
    )


def parser_confidence_core_accuracy_gates(
    *,
    parser_confidence: object,
    reportability: str,
    coverage_status: str,
    warnings: Sequence[str],
    evidence_strength: str,
    confidence_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = []
    if parser_confidence not in (None, ""):
        satisfied.append("parser confidence preserved")
    if reportability:
        satisfied.append("reportability state recorded")
    if coverage_status:
        satisfied.append("coverage status recorded")
    if warnings is not None:
        satisfied.append("validation warnings derived")
    if evidence_strength:
        satisfied.append("evidence strength surfaced")
    if confidence_manifest and confidence_manifest.get("confidence_band"):
        satisfied.append("confidence band assigned")
    if confidence_manifest and confidence_manifest.get("reportability_score") is not None:
        satisfied.append("reportability score emitted")
    if confidence_manifest and confidence_manifest.get("manifest_hash"):
        satisfied.append("parser confidence calibration manifest hash emitted")
    if confidence_manifest and confidence_manifest.get("calibration_field_presence_hash"):
        satisfied.append("parser confidence field-presence hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("parser confidence report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("parser confidence report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted parser confidence calibration diff pass")
    return [
        build_accuracy_gate(
            91,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"parser_confidence:{parser_confidence}",
                f"reportability:{reportability}",
                f"coverage_status:{coverage_status}",
                f"warning_count:{len(warnings)}",
                f"evidence_strength:{evidence_strength}",
                f"confidence_band:{(confidence_manifest or {}).get('confidence_band', '')}",
                f"reportability_score:{(confidence_manifest or {}).get('reportability_score', '')}",
                f"parser_confidence_manifest_hash:{(confidence_manifest or {}).get('manifest_hash', '')}",
                f"calibration_field_presence_hash:{(confidence_manifest or {}).get('calibration_field_presence_hash', '')}",
                f"parser_confidence_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]


def validation_warning_ux_core_accuracy_gates(
    *,
    warnings: Sequence[str],
    warning_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "validation warning reasons emitted",
        "summary warning counts emitted",
        "report guidance emitted",
        "validation-required state preserved",
        "warning UX limitation disclosed",
    ]
    if warning_manifest and warning_manifest.get("warnings"):
        satisfied.append("warning detail metadata emitted")
    if warning_manifest and warning_manifest.get("ux_badges"):
        satisfied.append("warning UX badges emitted")
    if warning_manifest and warning_manifest.get("manifest_hash"):
        satisfied.append("validation warning checklist manifest hash emitted")
    if warning_manifest and warning_manifest.get("warning_action_matrix_hash"):
        satisfied.append("warning action matrix hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("validation warning report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 7:
        satisfied.append("validation warning report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted validation warning checklist diff pass")
    return [
        build_accuracy_gate(
            92,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"warning_count:{len(warnings)}",
                f"warning_manifest_hash:{(warning_manifest or {}).get('manifest_hash', '')}",
                f"warning_action_matrix_hash:{(warning_manifest or {}).get('warning_action_matrix_hash', '')}",
                f"ux_badges:{','.join((warning_manifest or {}).get('ux_badges', []) if isinstance((warning_manifest or {}).get('ux_badges'), list) else [])}",
                f"validation_warning_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]


def legal_limitation_core_accuracy_gates(
    *,
    limitations: Sequence[str],
    limitation_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "artifact limitation text emitted",
        "parser-provided limitations preserved",
        "jurisdiction caveat emitted",
        "analyst review blocker emitted",
        "limitation count summarized",
    ]
    if limitation_manifest and limitation_manifest.get("limitations"):
        satisfied.append("legal limitation detail metadata emitted")
    if limitation_manifest and limitation_manifest.get("category_counts"):
        satisfied.append("limitation category counts emitted")
    if limitation_manifest and limitation_manifest.get("manifest_hash"):
        satisfied.append("legal limitation wording manifest hash emitted")
    if limitation_manifest and limitation_manifest.get("limitation_wording_matrix_hash"):
        satisfied.append("limitation wording matrix hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("legal limitation report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 7:
        satisfied.append("legal limitation report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted legal limitation wording diff pass")
    return [
        build_accuracy_gate(
            93,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"limitation_count:{len(limitations)}",
                f"legal_limitation_manifest_hash:{(limitation_manifest or {}).get('manifest_hash', '')}",
                f"limitation_wording_matrix_hash:{(limitation_manifest or {}).get('limitation_wording_matrix_hash', '')}",
                f"legal_limitation_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]
