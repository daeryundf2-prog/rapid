"""Commercial-claim wording guard."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

from .constants import FUNCTIONAL_DEFENSIBILITY_BATCH_ID


def build_claim_discipline_profile(
    *,
    commercial_claim_allowed: bool,
    non_commercial_count: int,
    readiness_score: int,
    validation_evidence_summary: Mapping[str, object],
    claim_discipline_manifest: Mapping[str, object],
) -> dict[str, object]:
    mapped_items = validation_evidence_summary.get("mapped_item_numbers")
    mapped_count = len(mapped_items) if isinstance(mapped_items, list) else 0
    failed_checks: list[str] = []
    if non_commercial_count:
        failed_checks.append("non-commercial-items-remain")
    if not commercial_claim_allowed:
        failed_checks.append("commercial-claim-blocked")
    if mapped_count < 120:
        failed_checks.append("all-items-validation-evidence-not-attached")
    return {
        "item_number": 45,
        "batch_id": FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
        "status": "complete" if commercial_claim_allowed and not failed_checks else "partial",
        "implemented_controls": {
            "commercial_claim_allowed": commercial_claim_allowed,
            "non_commercial_count": non_commercial_count,
            "readiness_score": readiness_score,
            "validation_evidence_mapped_count": mapped_count,
            "claim_discipline_manifest_hash": str(claim_discipline_manifest.get("manifest_hash") or ""),
            "release_claim_guard": (
                "allow-commercial-parity-wording"
                if commercial_claim_allowed
                else "block-commercial-parity-wording"
            ),
        },
        "passed_validation_check_ids": [
            "commercial-readiness-gate-computed",
            "non-commercial-item-count-emitted",
            "release-claim-text-derived-from-gate",
            "claim-discipline-manifest-hash-emitted",
            "operator-guidance-emitted-for-blocked-claims",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "commercial-claim-safety-gate",
            "commercial_claim_allowed": commercial_claim_allowed,
            "operator_warning": (
                "Commercial-grade wording is blocked until every item has validation evidence and no non-commercial items remain."
                if not commercial_claim_allowed
                else "Commercial wording may be used only with the attached validation evidence package."
            ),
        },
    }


def build_claim_discipline_manifest(
    *,
    commercial_claim_allowed: bool,
    non_commercial_count: int,
    readiness_score: int,
    validation_evidence_summary: Mapping[str, object],
) -> dict[str, object]:
    mapped_items = validation_evidence_summary.get("mapped_item_numbers")
    mapped_numbers = [int(value) for value in mapped_items] if isinstance(mapped_items, list) else []
    blocked_wording = [
        "commercial-grade",
        "AXIOM/WISDOM-class parity",
        "report-defensible",
        "validated for all artifacts",
        "forensic suite parity",
    ]
    allowed_wording = [
        "triage-oriented forensic workflow",
        "internally implemented with validation blockers disclosed",
        "use with attached validation evidence only",
    ]
    manifest_core: dict[str, object] = {
        "profile_version": "claim-discipline-manifest-v1",
        "item_number": 45,
        "batch_id": FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
        "gap_id": "#45",
        "commercial_claim_allowed": commercial_claim_allowed,
        "release_claim_guard": (
            "allow-commercial-parity-wording"
            if commercial_claim_allowed
            else "block-commercial-parity-wording"
        ),
        "readiness_score": readiness_score,
        "non_commercial_count": non_commercial_count,
        "validation_evidence_mapped_count": len(mapped_numbers),
        "validation_evidence_complete_for_all_items": len(set(mapped_numbers)) >= 120,
        "blocked_wording": [] if commercial_claim_allowed else blocked_wording,
        "allowed_wording": (
            ["commercial forensic suite parity may be claimed with attached evidence"]
            if commercial_claim_allowed
            else allowed_wording
        ),
        "required_disclaimer": (
            "Commercial-grade wording is blocked: disclose triage/validation limits and attach item-level evidence."
            if not commercial_claim_allowed
            else "Commercial-grade wording must cite the exact validation evidence package and release manifest."
        ),
        "ui_guardrails": {
            "show_commercial_badge": commercial_claim_allowed,
            "show_validation_blocker_badge": not commercial_claim_allowed,
            "disable_commercial_report_template": not commercial_claim_allowed,
            "require_disclaimer_in_reports": not commercial_claim_allowed,
        },
        "commercial_claim_allowed_only_if": [
            "commercial_claim_allowed=true",
            "non_commercial_count=0",
            "readiness_score=100",
            "validation evidence mapped for all 120 items",
            "commercial_grade gate passed for every item",
        ],
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(
            json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest(),
    }
