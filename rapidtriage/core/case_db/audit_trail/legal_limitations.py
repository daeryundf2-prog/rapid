"""Legal limitation wording and assessment of a report item."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ..constants import (
    LEGAL_LIMITATION_GAP_ID,
    LEGAL_LIMITATION_REPORT_GRADE_BLOCKERS,
    LEGAL_LIMITATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    LEGAL_LIMITATION_TRUSTED_DIFF_BLOCKER_93,
)
from ..helpers import stable_payload_sha256
from ..trusted_diffs import (
    legal_limitation_core_accuracy_gates,
    missing_report_quality_trusted_diff,
)


def build_report_item_legal_limitations(enriched: Mapping[str, object]) -> list[str]:
    metadata = enriched.get("metadata") if isinstance(enriched.get("metadata"), Mapping) else {}
    limitations = metadata.get("legal_limitations") or metadata.get("limitations") or metadata.get("commercial_grade_blockers")
    if isinstance(limitations, list):
        return [str(item) for item in limitations if str(item).strip()]
    source = str(enriched.get("source") or "")
    if source in {"artifacts", "indicators"}:
        return ["Artifact parser output should be validated against source evidence before testimony."]
    if source == "documents":
        return ["Indexed text can omit formatting, embedded objects, OCR uncertainty, or unsupported encodings."]
    if source == "files":
        return ["File metadata alone does not prove user intent or execution."]
    if source == "timeline":
        return ["Timeline rows require timezone and source-parser validation before final conclusions."]
    return ["Review source evidence, hashes, and parser limitations before report use."]


def legal_limitation_detail(limitation: str, *, source: str) -> dict[str, object]:
    text = str(limitation)
    lower = text.lower()
    category = "general-caution"
    scope = "report-item"
    wording_source = "rapidtriage-template"
    recommended_report_wording = text
    if "parser" in lower or "validated against source" in lower:
        category = "parser-validation"
        scope = "artifact-parser-output"
    elif "indexed text" in lower or "ocr" in lower or "formatting" in lower:
        category = "indexed-content"
        scope = "document-text-extraction"
    elif "file metadata" in lower or "intent" in lower:
        category = "metadata-interpretation"
        scope = "file-metadata"
    elif "timezone" in lower:
        category = "time-normalization"
        scope = "timeline"
    if source:
        wording_source = f"rapidtriage-{source}-template"
    return {
        "limitation": text,
        "category": category,
        "scope": scope,
        "wording_source": wording_source,
        "recommended_report_wording": recommended_report_wording,
        "requires_analyst_review": True,
        "requires_jurisdiction_review": True,
    }


def build_legal_limitation_manifest(
    *,
    limitations: Sequence[str],
    source: str,
    blockers: Sequence[str],
) -> dict[str, object]:
    details = [legal_limitation_detail(limitation, source=source) for limitation in limitations]
    category_counts: dict[str, int] = {}
    scope_counts: dict[str, int] = {}
    for item in details:
        category = str(item["category"])
        scope = str(item["scope"])
        category_counts[category] = category_counts.get(category, 0) + 1
        scope_counts[scope] = scope_counts.get(scope, 0) + 1
    manifest_core = {
        "profile_version": "legal-limitation-wording-manifest-v1",
        "item_number": 93,
        "limitation_count": len(details),
        "limitations": details,
        "category_counts": category_counts,
        "scope_counts": scope_counts,
        "blockers": list(blockers),
        "jurisdiction_review_required": True,
        "analyst_review_required": True,
        "commercial_gap_ids": [LEGAL_LIMITATION_GAP_ID],
        "commercial_claim_allowed": False,
    }
    wording_matrix = [
        {
            "category": str(item.get("category") or ""),
            "scope": str(item.get("scope") or ""),
            "wording_source": str(item.get("wording_source") or ""),
            "wording_hash": stable_payload_sha256(str(item.get("recommended_report_wording") or "")),
            "requires_analyst_review": bool(item.get("requires_analyst_review")),
            "requires_jurisdiction_review": bool(item.get("requires_jurisdiction_review")),
        }
        for item in details
    ]
    manifest_core["limitation_wording_matrix"] = wording_matrix
    manifest_core["limitation_wording_matrix_hash"] = stable_payload_sha256(wording_matrix)
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def build_legal_limitation_report_grade_validation_plan(
    *,
    limitations: Sequence[str],
    limitation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    limitation_details = (
        limitation_manifest.get("limitations")
        if isinstance(limitation_manifest.get("limitations"), list)
        else []
    )
    category_counts = (
        limitation_manifest.get("category_counts")
        if isinstance(limitation_manifest.get("category_counts"), Mapping)
        else {}
    )
    scope_counts = (
        limitation_manifest.get("scope_counts")
        if isinstance(limitation_manifest.get("scope_counts"), Mapping)
        else {}
    )
    wording_matrix = (
        limitation_manifest.get("limitation_wording_matrix")
        if isinstance(limitation_manifest.get("limitation_wording_matrix"), list)
        else []
    )
    ready_slots = [
        {
            "slot_id": "artifact-limitation-text-and-details",
            "status": "complete",
            "evidence": {
                "limitation_count": len(limitations),
                "detail_count": len(limitation_details),
            },
        },
        {
            "slot_id": "category-and-scope-counts",
            "status": "complete",
            "evidence": {
                "category_counts": dict(category_counts),
                "scope_counts": dict(scope_counts),
            },
        },
        {
            "slot_id": "jurisdiction-and-analyst-review-caveats",
            "status": "complete",
            "evidence": {
                "jurisdiction_review_required": bool(limitation_manifest.get("jurisdiction_review_required")),
                "analyst_review_required": bool(limitation_manifest.get("analyst_review_required")),
            },
        },
        {
            "slot_id": "wording-matrix",
            "status": "complete",
            "evidence": {
                "limitation_wording_matrix_hash": str(
                    limitation_manifest.get("limitation_wording_matrix_hash") or ""
                ),
                "wording_count": len(wording_matrix),
            },
        },
        {
            "slot_id": "legal-limitation-manifest",
            "status": "complete",
            "evidence": {
                "manifest_hash": str(limitation_manifest.get("manifest_hash") or ""),
                "profile_version": str(limitation_manifest.get("profile_version") or ""),
            },
        },
        {
            "slot_id": "commercial-claim-boundary",
            "status": "complete",
            "evidence": {
                "commercial_claim_allowed": bool(limitation_manifest.get("commercial_claim_allowed")),
                "commercial_gap_ids": list(limitation_manifest.get("commercial_gap_ids") or []),
            },
        },
        {
            "slot_id": "trusted-legal-wording-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        },
    ]
    blocking_slots: list[dict[str, object]] = []
    if len(limitation_details) != len(limitations):
        blocking_slots.append(
            {
                "slot_id": "limitation-detail-completeness",
                "status": "blocked",
                "blocker": "limitation-detail-completeness-required",
                "required_evidence": "limitation detail metadata for every artifact limitation string",
            }
        )
    if not limitations:
        blocking_slots.append(
            {
                "slot_id": "artifact-limitation-text-present",
                "status": "blocked",
                "blocker": "artifact-limitation-text-required",
                "required_evidence": "at least one artifact-specific legal limitation statement per report item",
            }
        )
    if not limitation_manifest.get("manifest_hash") or not limitation_manifest.get("limitation_wording_matrix_hash"):
        blocking_slots.append(
            {
                "slot_id": "legal-limitation-manifest-complete",
                "status": "blocked",
                "blocker": "legal-limitation-manifest-required",
                "required_evidence": "legal limitation manifest hash and wording matrix hash",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-legal-limitation-wording-diff",
                "status": "external-required",
                "blocker": LEGAL_LIMITATION_TRUSTED_DIFF_BLOCKER_93,
                "required_evidence": "trusted legal wording diff over limitation text, categories, scopes, manifest hash, and wording matrix",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "jurisdiction-approved-wording",
                "status": "external-required",
                "blocker": "jurisdiction-approved-wording-required",
                "required_evidence": "jurisdiction-specific approved limitation wording for shipped report templates",
            },
            {
                "slot_id": "formal-legal-review-signoff",
                "status": "external-required",
                "blocker": "formal-legal-review-signoff-required",
                "required_evidence": "formal legal or forensic lead signoff for wording, scope, and admissibility caveats",
            },
            {
                "slot_id": "artifact-family-limitation-corpus",
                "status": "external-required",
                "blocker": "artifact-family-limitation-corpus-required",
                "required_evidence": "fixture corpus proving every artifact family receives an appropriate limitation statement",
            },
            {
                "slot_id": "report-template-limitation-rendering-review",
                "status": "external-required",
                "blocker": "report-template-limitation-rendering-review-required",
                "required_evidence": "final report template review proving limitation text remains visible next to cited artifacts",
            },
            {
                "slot_id": "analyst-limitation-acknowledgement",
                "status": "external-required",
                "blocker": "analyst-limitation-acknowledgement-required",
                "required_evidence": "analyst workflow evidence requiring acknowledgement before final report export",
            },
        ]
    )
    plan_core: dict[str, object] = {
        "profile_version": LEGAL_LIMITATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 93,
        "commercial_gap_ids": [LEGAL_LIMITATION_GAP_ID],
        "plan_context": "case-db-report-item-legal-limitation",
        "limitation_count": len(limitations),
        "legal_limitation_manifest_hash": str(limitation_manifest.get("manifest_hash") or ""),
        "limitation_wording_matrix_hash": str(limitation_manifest.get("limitation_wording_matrix_hash") or ""),
        "category_counts": dict(category_counts),
        "scope_counts": dict(scope_counts),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(LEGAL_LIMITATION_REPORT_GRADE_BLOCKERS),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes artifact limitation wording auditable in the export payload, but commercial/legal claims require jurisdiction-approved wording, formal legal signoff, artifact-family corpus coverage, report-template rendering review, analyst acknowledgement, and trusted wording manifests.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def build_legal_limitations_assessment(
    enriched: Mapping[str, object],
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    limitations = build_report_item_legal_limitations(enriched)
    source = str(enriched.get("source") or "")
    blockers = [
        "limitation-text-is-template-or-parser-provided-and-requires-analyst-review",
        "jurisdiction-specific-admissibility-language-is-operator-owned",
    ]
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(LEGAL_LIMITATION_TRUSTED_DIFF_BLOCKER_93)
    limitation_manifest = build_legal_limitation_manifest(
        limitations=limitations,
        source=source,
        blockers=blockers,
    )
    legal_limitation_report_grade_validation_plan = build_legal_limitation_report_grade_validation_plan(
        limitations=limitations,
        limitation_manifest=limitation_manifest,
        trusted_diff=trusted_diff,
    )
    blockers = sorted({*blockers, *legal_limitation_report_grade_validation_plan["blockers"]})
    return {
        "component": "artifact-legal-limitation-statement",
        "status": "present" if limitations else "missing",
        "commercial_gap_ids": [LEGAL_LIMITATION_GAP_ID],
        "limitation_count": len(limitations),
        "limitation_details": limitation_manifest["limitations"],
        "limitation_category_counts": limitation_manifest["category_counts"],
        "limitation_scope_counts": limitation_manifest["scope_counts"],
        "legal_limitation_manifest": limitation_manifest,
        "legal_limitation_manifest_hash": limitation_manifest["manifest_hash"],
        "limitation_wording_matrix_hash": limitation_manifest["limitation_wording_matrix_hash"],
        "legal_limitation_report_grade_validation_plan": legal_limitation_report_grade_validation_plan,
        "legal_limitation_report_grade_validation_plan_hash": legal_limitation_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "legal_limitation_report_grade_ready_slot_count": legal_limitation_report_grade_validation_plan[
            "ready_slot_count"
        ],
        "legal_limitation_report_grade_blocking_slot_count": legal_limitation_report_grade_validation_plan[
            "blocking_slot_count"
        ],
        "trusted_legal_limitation_diff": dict(trusted_diff) if trusted_diff else missing_report_quality_trusted_diff(
            LEGAL_LIMITATION_GAP_ID,
            LEGAL_LIMITATION_TRUSTED_DIFF_BLOCKER_93,
            trusted_tool="legal-limitation-wording-review",
        ),
        "core_accuracy_gates": legal_limitation_core_accuracy_gates(
            limitations=limitations,
            limitation_manifest=limitation_manifest,
            trusted_diff=trusted_diff,
            report_grade_validation_plan=legal_limitation_report_grade_validation_plan,
        ),
        "ready_for_court_report": False,
        "blockers": blockers,
    }
