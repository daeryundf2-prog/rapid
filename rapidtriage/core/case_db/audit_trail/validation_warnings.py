"""Validation warnings and assessment of a report item."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ...trusted_diff import missing_trusted_diff
from ...validation_state import move_unrecorded_slots
from ..constants import (
    PARSER_CONFIDENCE_GAP_ID,
    PARSER_CONFIDENCE_TRUSTED_DIFF_BLOCKER_91,
    VALIDATION_WARNING_REPORT_GRADE_BLOCKERS,
    VALIDATION_WARNING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    VALIDATION_WARNING_TRUSTED_DIFF_BLOCKER_92,
    VALIDATION_WARNING_UX_GAP_ID,
)
from ..helpers import stable_payload_sha256
from ..trusted_diffs import (
    parser_confidence_core_accuracy_gates,
    validation_warning_ux_core_accuracy_gates,
)
from ..validation_plans import blocked_slot, external_slot, ready_slot
from .parser_confidence import (
    build_parser_confidence_calibration_manifest,
    build_parser_confidence_report_grade_validation_plan,
)


def validation_warning_detail(warning: str) -> dict[str, object]:
    severity = "medium"
    category = "general-validation"
    action = "Review source evidence and parser limitations before reporting."
    badge = "validation-required"
    if warning == "source-hash-not-present-in-record":
        severity = "high"
        category = "source-integrity"
        action = "Attach or calculate source/record hashes before final report use."
        badge = "hash-missing"
    elif warning == "parser-confidence-not-present":
        severity = "high"
        category = "parser-confidence"
        action = "Attach parser confidence or mark the row as validation-required."
        badge = "confidence-missing"
    elif warning.startswith("reportability-"):
        category = "reportability"
        action = "Confirm reportability wording and analyst review status before inclusion."
        badge = "reportability-review"
    elif warning.startswith("coverage-"):
        category = "coverage"
        action = "Validate parser coverage against fixture/trusted-tool evidence."
        badge = "coverage-review"
    elif warning == "source-parser-validation-required":
        severity = "high"
        category = "parser-validation"
        action = "Resolve parser validation-required state with source evidence or trusted diff."
        badge = "parser-validation"
    elif warning == "commercial-grade-ready-false":
        severity = "high"
        category = "commercial-readiness"
        action = "Keep commercial/report-defensible claims blocked until validation evidence is attached."
        badge = "commercial-blocked"
    return {
        "warning": warning,
        "severity": severity,
        "category": category,
        "badge": badge,
        "recommended_action": action,
    }


def build_validation_warning_checklist_manifest(warnings: Sequence[str]) -> dict[str, object]:
    details = [validation_warning_detail(str(warning)) for warning in warnings]
    severity_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for item in details:
        severity = str(item["severity"])
        category = str(item["category"])
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        category_counts[category] = category_counts.get(category, 0) + 1
    manifest_core = {
        "profile_version": "validation-warning-checklist-manifest-v1",
        "item_number": 92,
        "warning_count": len(details),
        "warnings": details,
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "ux_badges": sorted({str(item["badge"]) for item in details}),
        "validation_required": bool(details),
        "commercial_gap_ids": [VALIDATION_WARNING_UX_GAP_ID],
        "commercial_claim_allowed": False,
        "trusted_checklist_required": True,
    }
    action_matrix = [
        {
            "warning": str(item.get("warning") or ""),
            "severity": str(item.get("severity") or ""),
            "category": str(item.get("category") or ""),
            "badge": str(item.get("badge") or ""),
            "recommended_action_hash": stable_payload_sha256(str(item.get("recommended_action") or "")),
        }
        for item in details
    ]
    manifest_core["warning_action_matrix"] = action_matrix
    manifest_core["warning_action_matrix_hash"] = stable_payload_sha256(action_matrix)
    # WHY: warnings carry row metadata text (reportability, coverage_status) that imported JSON can give a lone
    # surrogate; strict UTF-8 raised there, and backslashreplace leaves the digest of valid text unchanged.
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def build_validation_warning_report_grade_validation_plan(
    *,
    warnings: Sequence[str],
    warning_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    warning_details = (
        warning_manifest.get("warnings")
        if isinstance(warning_manifest.get("warnings"), list)
        else []
    )
    ux_badges = (
        warning_manifest.get("ux_badges")
        if isinstance(warning_manifest.get("ux_badges"), list)
        else []
    )
    severity_counts = (
        warning_manifest.get("severity_counts")
        if isinstance(warning_manifest.get("severity_counts"), Mapping)
        else {}
    )
    category_counts = (
        warning_manifest.get("category_counts")
        if isinstance(warning_manifest.get("category_counts"), Mapping)
        else {}
    )
    action_matrix = (
        warning_manifest.get("warning_action_matrix")
        if isinstance(warning_manifest.get("warning_action_matrix"), list)
        else []
    )
    ready_slots = [
        ready_slot(
            "warning-reasons-and-details",
            {
                "warning_count": len(warnings),
                "detail_count": len(warning_details),
            },
        ),
        ready_slot(
            "severity-and-category-counts",
            {
                "severity_counts": dict(severity_counts),
                "category_counts": dict(category_counts),
            },
        ),
        ready_slot(
            "warning-ux-badges",
            {
                "ux_badges": list(ux_badges),
                "badge_count": len(ux_badges),
            },
        ),
        ready_slot(
            "warning-action-matrix",
            {
                "warning_action_matrix_hash": str(warning_manifest.get("warning_action_matrix_hash") or ""),
                "action_count": len(action_matrix),
            },
        ),
        ready_slot(
            "validation-required-state",
            {
                "validation_required": bool(warning_manifest.get("validation_required")),
                "commercial_claim_allowed": bool(warning_manifest.get("commercial_claim_allowed")),
            },
        ),
        ready_slot(
            "warning-checklist-manifest",
            {
                "manifest_hash": str(warning_manifest.get("manifest_hash") or ""),
                "trusted_checklist_required": bool(warning_manifest.get("trusted_checklist_required")),
            },
        ),
        ready_slot(
            "trusted-warning-checklist-diff-disclosure",
            {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        ),
    ]
    blocking_slots: list[dict[str, object]] = []
    if len(warning_details) != len(warnings):
        blocking_slots.append(
            blocked_slot(
                "warning-detail-completeness",
                "warning-detail-completeness-required",
                "warning detail metadata for every warning reason",
            )
        )
    if warnings and not ux_badges:
        blocking_slots.append(
            blocked_slot(
                "warning-badge-presence",
                "warning-badge-presence-required",
                "UX badge for every validation warning family",
            )
        )
    if not warning_manifest.get("manifest_hash") or not warning_manifest.get("warning_action_matrix_hash"):
        blocking_slots.append(
            blocked_slot(
                "warning-checklist-manifest-complete",
                "validation-warning-checklist-manifest-required",
                "warning checklist manifest hash and action matrix hash",
            )
        )
    if trusted_status != "pass":
        blocking_slots.append(
            external_slot(
                "trusted-validation-warning-checklist-diff",
                VALIDATION_WARNING_TRUSTED_DIFF_BLOCKER_92,
                "trusted warning checklist diff over warning reasons, badges, actions, and severity/category counts",
            )
        )
    blocking_slots.extend(
        [
            external_slot(
                "all-table-warning-badge-coverage",
                "all-table-warning-badge-coverage-required",
                "warning badges visible in every artifact/search/report table that can expose partial evidence",
            ),
            external_slot(
                "warning-ux-e2e",
                "warning-ux-e2e-required",
                "end-to-end UX checks proving warnings persist from table row to detail view to report export",
            ),
            external_slot(
                "report-template-warning-rendering-review",
                "report-template-warning-rendering-review-required",
                "final report template review proving warning badges/text are visible and not collapsed away",
            ),
            external_slot(
                "warning-action-playbook-review",
                "warning-action-playbook-review-required",
                "forensic lead review of recommended actions and escalation wording per warning family",
            ),
            external_slot(
                "accessibility-warning-badge-review",
                "accessibility-warning-badge-review-required",
                "accessibility review for warning badge color, text, and keyboard/screen-reader exposure",
            ),
        ]
    )
    move_unrecorded_slots(ready_slots, blocking_slots)
    plan_core: dict[str, object] = {
        "profile_version": VALIDATION_WARNING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 92,
        "commercial_gap_ids": [VALIDATION_WARNING_UX_GAP_ID],
        "plan_context": "case-db-report-item-validation-warning-ux",
        "warning_count": len(warnings),
        "warning_manifest_hash": str(warning_manifest.get("manifest_hash") or ""),
        "warning_action_matrix_hash": str(warning_manifest.get("warning_action_matrix_hash") or ""),
        "ux_badges": list(ux_badges),
        "severity_counts": dict(severity_counts),
        "category_counts": dict(category_counts),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(VALIDATION_WARNING_REPORT_GRADE_BLOCKERS),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes validation warnings visible in the export payload, but commercial UX claims require all-table badge coverage, e2e warning persistence, report-template review, action-playbook review, accessibility review, and trusted checklist manifests.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def build_report_item_validation_assessment(
    enriched: Mapping[str, object],
    *,
    parser_confidence_trusted_diff: Mapping[str, object] | None = None,
    validation_warning_trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    source_reference = enriched.get("source_reference") if isinstance(enriched.get("source_reference"), Mapping) else {}
    metadata = enriched.get("metadata") if isinstance(enriched.get("metadata"), Mapping) else {}
    warnings: list[str] = []
    parser_confidence = source_reference.get("parser_confidence") or metadata.get("parser_confidence")
    reportability = str(source_reference.get("reportability") or metadata.get("reportability") or "")
    coverage_status = str(source_reference.get("coverage_status") or metadata.get("coverage_status") or "")
    if not source_reference.get("source_hashes") and not source_reference.get("record_hashes"):
        warnings.append("source-hash-not-present-in-record")
    if not parser_confidence:
        warnings.append("parser-confidence-not-present")
    if reportability and reportability not in {"reportable", "reviewed-reportable"}:
        warnings.append(f"reportability-{reportability}")
    if coverage_status and coverage_status not in {"implemented", "fixture-backed-baseline"}:
        warnings.append(f"coverage-{coverage_status}")
    if metadata.get("validation_required") is True:
        warnings.append("source-parser-validation-required")
    if metadata.get("commercial_grade_ready") is False:
        warnings.append("commercial-grade-ready-false")
    evidence_strength = str(source_reference.get("evidence_strength") or metadata.get("evidence_strength") or "")
    confidence_manifest = build_parser_confidence_calibration_manifest(
        parser_confidence=parser_confidence,
        reportability=reportability,
        coverage_status=coverage_status,
        warnings=warnings,
        evidence_strength=evidence_strength,
    )
    warning_manifest = build_validation_warning_checklist_manifest(warnings)
    parser_confidence_report_grade_validation_plan = build_parser_confidence_report_grade_validation_plan(
        parser_confidence=parser_confidence,
        reportability=reportability,
        coverage_status=coverage_status,
        warnings=warnings,
        evidence_strength=evidence_strength,
        confidence_manifest=confidence_manifest,
        trusted_diff=parser_confidence_trusted_diff,
    )
    validation_warning_report_grade_validation_plan = build_validation_warning_report_grade_validation_plan(
        warnings=warnings,
        warning_manifest=warning_manifest,
        trusted_diff=validation_warning_trusted_diff,
    )
    blockers = [
        blocker
        for blocker, diff in (
            (PARSER_CONFIDENCE_TRUSTED_DIFF_BLOCKER_91, parser_confidence_trusted_diff),
            (VALIDATION_WARNING_TRUSTED_DIFF_BLOCKER_92, validation_warning_trusted_diff),
        )
        if not diff or diff.get("status") != "pass"
    ]
    blockers = sorted(
        {
            *blockers,
            *parser_confidence_report_grade_validation_plan["blockers"],
            *validation_warning_report_grade_validation_plan["blockers"],
        }
    )
    return {
        "commercial_gap_ids": [PARSER_CONFIDENCE_GAP_ID, VALIDATION_WARNING_UX_GAP_ID],
        "parser_confidence": parser_confidence,
        "confidence_band": confidence_manifest["confidence_band"],
        "reportability_score": confidence_manifest["reportability_score"],
        "reportability": reportability,
        "coverage_status": coverage_status,
        "evidence_strength": evidence_strength,
        "parser_confidence_calibration_manifest": confidence_manifest,
        "parser_confidence_manifest_hash": confidence_manifest["manifest_hash"],
        "calibration_field_presence_hash": confidence_manifest["calibration_field_presence_hash"],
        "parser_confidence_report_grade_validation_plan": parser_confidence_report_grade_validation_plan,
        "parser_confidence_report_grade_validation_plan_hash": parser_confidence_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "parser_confidence_report_grade_ready_slot_count": parser_confidence_report_grade_validation_plan[
            "ready_slot_count"
        ],
        "parser_confidence_report_grade_blocking_slot_count": parser_confidence_report_grade_validation_plan[
            "blocking_slot_count"
        ],
        "validation_required": bool(warnings),
        "warnings": warnings,
        "warning_details": warning_manifest["warnings"],
        "warning_severity_counts": warning_manifest["severity_counts"],
        "warning_category_counts": warning_manifest["category_counts"],
        "warning_ux_badges": warning_manifest["ux_badges"],
        "validation_warning_checklist_manifest": warning_manifest,
        "validation_warning_manifest_hash": warning_manifest["manifest_hash"],
        "warning_action_matrix_hash": warning_manifest["warning_action_matrix_hash"],
        "validation_warning_report_grade_validation_plan": validation_warning_report_grade_validation_plan,
        "validation_warning_report_grade_validation_plan_hash": validation_warning_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "validation_warning_report_grade_ready_slot_count": validation_warning_report_grade_validation_plan[
            "ready_slot_count"
        ],
        "validation_warning_report_grade_blocking_slot_count": validation_warning_report_grade_validation_plan[
            "blocking_slot_count"
        ],
        "trusted_parser_confidence_diff": dict(parser_confidence_trusted_diff)
        if parser_confidence_trusted_diff
        else missing_trusted_diff(
            PARSER_CONFIDENCE_GAP_ID,
            PARSER_CONFIDENCE_TRUSTED_DIFF_BLOCKER_91,
            trusted_tool="parser-confidence-calibration",
        ),
        "trusted_validation_warning_diff": dict(validation_warning_trusted_diff)
        if validation_warning_trusted_diff
        else missing_trusted_diff(
            VALIDATION_WARNING_UX_GAP_ID,
            VALIDATION_WARNING_TRUSTED_DIFF_BLOCKER_92,
            trusted_tool="validation-warning-checklist",
        ),
        "blockers": blockers,
        "core_accuracy_gates": [
            *parser_confidence_core_accuracy_gates(
                parser_confidence=parser_confidence,
                reportability=reportability,
                coverage_status=coverage_status,
                warnings=warnings,
                evidence_strength=evidence_strength,
                confidence_manifest=confidence_manifest,
                trusted_diff=parser_confidence_trusted_diff,
                report_grade_validation_plan=parser_confidence_report_grade_validation_plan,
            ),
            *validation_warning_ux_core_accuracy_gates(
                warnings=warnings,
                warning_manifest=warning_manifest,
                trusted_diff=validation_warning_trusted_diff,
                report_grade_validation_plan=validation_warning_report_grade_validation_plan,
            ),
        ],
        "guidance": "Resolve validation warnings and verify source evidence before using this item as a final report conclusion.",
    }
