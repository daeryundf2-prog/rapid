"""Parser confidence calibration of a report item."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ..constants import (
    PARSER_CONFIDENCE_GAP_ID,
    PARSER_CONFIDENCE_REPORT_GRADE_BLOCKERS,
    PARSER_CONFIDENCE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    PARSER_CONFIDENCE_TRUSTED_DIFF_BLOCKER_91,
)
from ..helpers import optional_float, stable_payload_sha256


def parser_confidence_band(parser_confidence: object) -> str:
    score = optional_float(parser_confidence)
    if score is None:
        return "missing"
    if score >= 0.85:
        return "high"
    if score >= 0.6:
        return "medium"
    return "low-validation-required"


def parser_reportability_score(
    *,
    parser_confidence: object,
    reportability: str,
    coverage_status: str,
    warnings: Sequence[str],
    evidence_strength: str,
) -> int:
    score = 0
    confidence = optional_float(parser_confidence)
    if confidence is not None:
        score += round(max(0.0, min(1.0, confidence)) * 40)
    if reportability in {"reportable", "reviewed-reportable", "reviewed-report-candidate"}:
        score += 20
    elif reportability:
        score += 8
    if coverage_status in {"implemented", "fixture-backed-baseline", "validated"}:
        score += 15
    elif coverage_status:
        score += 6
    if evidence_strength:
        score += 15
    score += max(0, 10 - min(len(warnings), 10))
    return min(100, score)


def build_parser_confidence_calibration_manifest(
    *,
    parser_confidence: object,
    reportability: str,
    coverage_status: str,
    warnings: Sequence[str],
    evidence_strength: str,
) -> dict[str, object]:
    confidence_score = optional_float(parser_confidence)
    band = parser_confidence_band(parser_confidence)
    reportability_score = parser_reportability_score(
        parser_confidence=parser_confidence,
        reportability=reportability,
        coverage_status=coverage_status,
        warnings=warnings,
        evidence_strength=evidence_strength,
    )
    manifest_core = {
        "profile_version": "parser-confidence-calibration-manifest-v1",
        "item_number": 91,
        "parser_confidence": confidence_score,
        "confidence_band": band,
        "reportability": reportability,
        "coverage_status": coverage_status,
        "warning_count": len(warnings),
        "warnings": list(warnings),
        "evidence_strength": evidence_strength,
        "reportability_score": reportability_score,
        "calibration_basis": [
            "parser-provided-confidence-or-review-default",
            "reportability-state",
            "coverage-status",
            "validation-warning-count",
            "evidence-strength",
        ],
        "commercial_gap_ids": [PARSER_CONFIDENCE_GAP_ID],
        "commercial_claim_allowed": False,
        "trusted_calibration_required": True,
    }
    field_presence = {
        "parser_confidence": confidence_score is not None,
        "confidence_band": bool(band),
        "reportability": bool(reportability),
        "coverage_status": bool(coverage_status),
        "warning_count": True,
        "evidence_strength": bool(evidence_strength),
        "reportability_score": True,
    }
    manifest_core["calibration_field_presence"] = field_presence
    manifest_core["calibration_field_presence_hash"] = stable_payload_sha256(field_presence)
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def build_parser_confidence_report_grade_validation_plan(
    *,
    parser_confidence: object,
    reportability: str,
    coverage_status: str,
    warnings: Sequence[str],
    evidence_strength: str,
    confidence_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    confidence_score = optional_float(parser_confidence)
    calibration_field_presence = (
        confidence_manifest.get("calibration_field_presence")
        if isinstance(confidence_manifest.get("calibration_field_presence"), Mapping)
        else {}
    )
    ready_slots = [
        {
            "slot_id": "parser-confidence-band-and-score",
            "status": "complete",
            "evidence": {
                "parser_confidence": confidence_score,
                "confidence_band": str(confidence_manifest.get("confidence_band") or ""),
            },
        },
        {
            "slot_id": "reportability-and-score",
            "status": "complete",
            "evidence": {
                "reportability": reportability,
                "reportability_score": confidence_manifest.get("reportability_score"),
            },
        },
        {
            "slot_id": "coverage-warning-evidence-strength",
            "status": "complete",
            "evidence": {
                "coverage_status": coverage_status,
                "warning_count": len(warnings),
                "evidence_strength": evidence_strength,
            },
        },
        {
            "slot_id": "calibration-manifest",
            "status": "complete",
            "evidence": {
                "manifest_hash": str(confidence_manifest.get("manifest_hash") or ""),
                "calibration_field_presence_hash": str(
                    confidence_manifest.get("calibration_field_presence_hash") or ""
                ),
            },
        },
        {
            "slot_id": "calibration-basis",
            "status": "complete",
            "evidence": {
                "basis": list(confidence_manifest.get("calibration_basis") or []),
                "field_presence": dict(calibration_field_presence),
            },
        },
        {
            "slot_id": "trusted-calibration-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        },
    ]
    blocking_slots: list[dict[str, object]] = []
    if confidence_score is None:
        blocking_slots.append(
            {
                "slot_id": "parser-confidence-present",
                "status": "blocked",
                "blocker": "parser-confidence-required",
                "required_evidence": "parser confidence value for every report item",
            }
        )
    if not reportability:
        blocking_slots.append(
            {
                "slot_id": "reportability-state",
                "status": "blocked",
                "blocker": "reportability-state-required",
                "required_evidence": "reportability decision for every report item",
            }
        )
    if not coverage_status:
        blocking_slots.append(
            {
                "slot_id": "coverage-status",
                "status": "blocked",
                "blocker": "coverage-status-required",
                "required_evidence": "parser coverage status for every report item",
            }
        )
    if not evidence_strength:
        blocking_slots.append(
            {
                "slot_id": "evidence-strength",
                "status": "blocked",
                "blocker": "evidence-strength-required",
                "required_evidence": "evidence-strength classification for every report item",
            }
        )
    if not confidence_manifest.get("manifest_hash") or not confidence_manifest.get("calibration_field_presence_hash"):
        blocking_slots.append(
            {
                "slot_id": "confidence-calibration-manifest-complete",
                "status": "blocked",
                "blocker": "parser-confidence-calibration-manifest-required",
                "required_evidence": "calibration manifest hash and field-presence hash",
            }
        )
    missing_fields = [key for key, present in calibration_field_presence.items() if not present]
    if missing_fields:
        blocking_slots.append(
            {
                "slot_id": "calibration-field-completeness",
                "status": "blocked",
                "blocker": "parser-confidence-calibration-field-completeness-required",
                "required_evidence": "all calibration field-presence entries satisfied",
                "missing_fields": missing_fields,
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-parser-confidence-calibration-diff",
                "status": "external-required",
                "blocker": PARSER_CONFIDENCE_TRUSTED_DIFF_BLOCKER_91,
                "required_evidence": "trusted calibration manifest diff over confidence, band, score, reportability, coverage, warnings, and evidence strength",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "parser-specific-calibration-table",
                "status": "external-required",
                "blocker": "parser-specific-calibration-table-required",
                "required_evidence": "per-parser confidence calibration table and threshold rationale",
            },
            {
                "slot_id": "cross-tool-confidence-validation",
                "status": "external-required",
                "blocker": "cross-tool-confidence-validation-required",
                "required_evidence": "cross-tool confidence comparison for representative parser families",
            },
            {
                "slot_id": "low-confidence-fp-fn-corpus",
                "status": "external-required",
                "blocker": "low-confidence-fp-fn-corpus-required",
                "required_evidence": "false-positive/false-negative corpus covering low and medium confidence bands",
            },
            {
                "slot_id": "reportability-threshold-review",
                "status": "external-required",
                "blocker": "reportability-threshold-review-required",
                "required_evidence": "reviewed thresholds mapping confidence bands to reportability wording",
            },
            {
                "slot_id": "release-parser-confidence-policy-lock",
                "status": "external-required",
                "blocker": "release-parser-confidence-policy-lock-required",
                "required_evidence": "release-build parser confidence policy/version lock",
            },
        ]
    )
    plan_core: dict[str, object] = {
        "profile_version": PARSER_CONFIDENCE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 91,
        "commercial_gap_ids": [PARSER_CONFIDENCE_GAP_ID],
        "plan_context": "case-db-report-item-validation-assessment",
        "parser_confidence": confidence_score,
        "confidence_band": str(confidence_manifest.get("confidence_band") or ""),
        "reportability": reportability,
        "coverage_status": coverage_status,
        "warning_count": len(warnings),
        "evidence_strength": evidence_strength,
        "reportability_score": confidence_manifest.get("reportability_score"),
        "calibration_manifest_hash": str(confidence_manifest.get("manifest_hash") or ""),
        "calibration_field_presence_hash": str(confidence_manifest.get("calibration_field_presence_hash") or ""),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(PARSER_CONFIDENCE_REPORT_GRADE_BLOCKERS),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes one report item confidence-scored and reviewable, but commercial parser-confidence claims require parser-specific calibration tables, cross-tool validation, low-confidence FP/FN corpus, reportability threshold review, release policy locks, and trusted calibration manifests.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}
