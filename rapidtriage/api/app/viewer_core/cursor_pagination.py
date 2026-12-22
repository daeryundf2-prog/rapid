"""Cursor pagination coverage manifest, profile and accuracy gates."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.forensic_accuracy import build_accuracy_gate
from ....core.independent_reference import not_validated
from ..constants import (
    FUNCTIONAL_SCALE_BATCH_ID,
    PAGINATION_TRUSTED_DIFF_BLOCKER_78,
    PAGINATION_TRUSTED_TOOLS,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..helpers import ascii_json_sha256


def build_cursor_api_coverage_manifest(
    *,
    collection_name: str,
    total: int,
    returned: int,
    has_more: bool,
    pagination_manifest: Mapping[str, object],
) -> dict[str, object]:
    covered_families = [
        "files",
        "docs",
        "timeline",
        "indicators",
        "artifact-groups",
    ]
    required_families = [
        *covered_families,
        "search-results",
        "case-db-review-candidates",
        "report-candidates",
    ]
    missing_families = [family for family in required_families if family not in covered_families]
    manifest_core = {
        "profile": "cursor-api-coverage-manifest-v1",
        "item_number": 31,
        "gap_id": "#31",
        "collection": collection_name,
        "total": int(total),
        "returned": int(returned),
        "has_more": bool(has_more),
        "pagination_manifest_hash": str(pagination_manifest.get("manifest_hash") or ""),
        "page_window_id": str(pagination_manifest.get("page_window_id") or ""),
        "covered_endpoint_families": covered_families,
        "required_endpoint_families": required_families,
        "missing_endpoint_families": missing_families,
        "endpoint_family_count": len(covered_families),
        "bounded_limit": True,
        "cursor_tokens": True,
        "offset_compatible": True,
        "snapshot_isolation": False,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["pagination"]],
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": ascii_json_sha256(manifest_core),
    }


def cursor_api_functional_profile(
    collection_name: str,
    *,
    total: int,
    returned: int,
    has_more: bool,
    coverage_manifest: Mapping[str, object],
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_SCALE_BATCH_ID,
        "item_number": 31,
        "gap_id": "#31",
        "component": "cursor-apis-everywhere",
        "status": "implemented-for-run-output-endpoints-validation-required",
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": {
            "collection": collection_name,
            "total": total,
            "returned": returned,
            "has_more": has_more,
            "cursor_tokens": True,
            "offset_compatible": True,
            "bounded_limit": True,
            "snapshot_isolation": False,
            "coverage_manifest_hash": str(coverage_manifest.get("manifest_hash") or ""),
            "pagination_manifest_hash": str(coverage_manifest.get("pagination_manifest_hash") or ""),
            "covered_endpoint_family_count": len(coverage_manifest.get("covered_endpoint_families", []))
            if isinstance(coverage_manifest.get("covered_endpoint_families"), list)
            else 0,
            "missing_endpoint_families": list(coverage_manifest.get("missing_endpoint_families", []))
            if isinstance(coverage_manifest.get("missing_endpoint_families"), list)
            else [],
        },
        "covered_endpoint_families": [
            "files",
            "docs",
            "timeline",
            "indicators",
            "artifact-groups",
        ],
        "blockers": [
            "case-db-review-and-report-candidate-pagination-still-needs-endpoint-level-proof",
            "cursor-is-offset-token-not-snapshot-isolated-database-cursor",
            PAGINATION_TRUSTED_DIFF_BLOCKER_78,
        ],
        "validation_evidence": [
            "api-pagination-response-emits-functional-priority-profile",
            "unit-test-asserts-cursor-profile-on-files-endpoint",
        ],
    }


def pagination_core_accuracy_gates(
    collection_name: str,
    *,
    total: int,
    returned: int,
    has_more: bool,
    pagination_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "cursor token emitted",
        "offset/limit/total recorded",
        "next/previous cursor support",
        "bounded row return",
        "snapshot isolation limitation warning",
        "pagination cursor manifest hash emitted",
        "page window id emitted",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted pagination cursor manifest diff pass")
    evidence_refs = [f"collection:{collection_name}", f"total:{total}", f"returned:{returned}", f"has_more:{has_more}"]
    if pagination_manifest:
        evidence_refs.append(f"manifest_hash:{pagination_manifest.get('manifest_hash', '')}")
        evidence_refs.append(f"page_window_id:{pagination_manifest.get('page_window_id', '')}")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        satisfied.append("pagination cursor report-grade validation plan emitted")
        satisfied.append("pagination cursor report-grade ready slots emitted")
        evidence_refs.append(
            f"pagination_cursor_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256')}"
        )
        evidence_refs.append(f"pagination_cursor_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}")
        evidence_refs.append(
            f"pagination_cursor_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}"
        )
    return [
        build_accuracy_gate(
            78,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def missing_pagination_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["pagination"]],
        "blocker": PAGINATION_TRUSTED_DIFF_BLOCKER_78,
        "required_trusted_tools": sorted(PAGINATION_TRUSTED_TOOLS),
    }
