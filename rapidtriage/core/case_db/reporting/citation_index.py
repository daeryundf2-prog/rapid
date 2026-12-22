"""Report citation index: rows, manifest, validation plan and trusted diff."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ...forensic_accuracy import build_accuracy_gate
from ..constants import (
    REPORT_CITATION_REPORT_GRADE_BLOCKERS,
    REPORT_CITATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from ..helpers import stable_payload_sha256
from ..review import build_source_review_handoff, source_citation_package_hash
from .candidate_citations import citation_source_reference_has_hash
from .uplift import case_report_commercial_uplift_evidence


def build_report_citation_index(items: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    citations: dict[str, dict[str, object]] = {}
    for item in items:
        review_id = str(item.get("review_citation_id") or "")
        target_id = str(item.get("target_citation_id") or "")
        if review_id:
            citations[review_id] = {
                "citation_id": review_id,
                "role": "review-decision",
                "target_type": str(item.get("target_type") or ""),
                "target_id": str(item.get("target_id") or ""),
                "title": str(item.get("title") or ""),
                "copy_safe_citation": copy_safe_report_citation(
                    citation_id=review_id,
                    role="review-decision",
                    item=item,
                ),
                "source_viewer_locator": report_citation_source_viewer_locator(
                    citation_id=review_id,
                    role="review-decision",
                    item=item,
                ),
                "commercial_gap_ids": ["#64"],
                "report_use": "cite-review-decision-with-source-record",
            }
        if target_id:
            source_reference = item.get("source_reference") if isinstance(item.get("source_reference"), Mapping) else {}
            source_package = item.get("source_citation_package") if isinstance(item.get("source_citation_package"), Mapping) else {}
            citations[target_id] = {
                "citation_id": target_id,
                "role": "source-record",
                "target_type": str(item.get("target_type") or ""),
                "target_id": str(item.get("target_id") or ""),
                "title": str(item.get("title") or ""),
                "path": str(item.get("path") or ""),
                "source_reference": source_reference,
                "source_citation_package_hash": source_citation_package_hash(source_package),
                "source_review_handoff": build_source_review_handoff(source_package),
                "source_hash_status": "present" if citation_source_reference_has_hash(source_reference) else "missing",
                "parser_version_status": "present" if source_reference.get("parser_version") else "missing",
                "copy_safe_citation": copy_safe_report_citation(
                    citation_id=target_id,
                    role="source-record",
                    item=item,
                ),
                "source_viewer_locator": report_citation_source_viewer_locator(
                    citation_id=target_id,
                    role="source-record",
                    item=item,
                ),
                "commercial_gap_ids": ["#64"],
                "report_use": "cite-source-record-with-review-decision",
                "core_accuracy_gates": citation_manager_core_accuracy_gates(citation_count=1, has_source_reference=bool(item.get("source_reference"))),
            }
    return [attach_citation_row_hash(citations[key]) for key in sorted(citations)]


def build_report_citation_manager(citation_index: Sequence[Mapping[str, object]]) -> dict[str, object]:
    coverage_profile = build_report_citation_coverage_profile(citation_index)
    citation_index_manifest = build_report_citation_index_manifest(citation_index)
    validation_plan = build_report_citation_report_grade_validation_plan(
        citation_index=citation_index,
        coverage_profile=coverage_profile,
        citation_index_manifest=citation_index_manifest,
        plan_context="case-db-report-export",
    )
    gates = citation_manager_core_accuracy_gates(
        citation_count=len(citation_index),
        has_source_reference=any(bool(item.get("source_reference")) for item in citation_index),
        citation_index_manifest=citation_index_manifest,
        report_grade_validation_plan=validation_plan,
    )
    blockers = [
        "citation-index-depends-on-imported-source-reference-completeness",
        "analyst-must-verify-source-hashes-parser-confidence-and-review-history-before-report-use",
        "trusted-citation-index-diff-is-required-before-commercial-claim",
    ]
    blockers = sorted({*blockers, *REPORT_CITATION_REPORT_GRADE_BLOCKERS})
    return {
        "component": "report-citation-manager",
        "status": "implemented-baseline-validation-required",
        "commercial_gap_ids": ["#64"],
        "citation_count": len(citation_index),
        "coverage_profile": coverage_profile,
        "citation_index_manifest": citation_index_manifest,
        "citation_index_manifest_hash": citation_index_manifest["manifest_hash"],
        "report_citation_report_grade_validation_plan": validation_plan,
        "report_citation_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "blockers": blockers,
        "recommended_validation": [
            "Confirm every report item has both a review citation and source-record citation.",
            "Preserve the exported citation index with the report and source hash manifest.",
            "Attach a trusted citation-index diff, exhibit numbering review, jurisdiction template review, and reviewer sign-off before court package use.",
        ],
        "core_accuracy_gates": gates,
        "commercial_uplift_evidence": case_report_commercial_uplift_evidence(
            item_number=64,
            component="report-citation-manager",
            core_accuracy_gates=gates,
            blockers=blockers,
            source_refs=[
                f"citation_count:{len(citation_index)}",
                f"citation_index_manifest_hash:{citation_index_manifest['manifest_hash']}",
            ],
            controls={
                "citation_count": len(citation_index),
                "citation_index_manifest_hash": citation_index_manifest["manifest_hash"],
                "citation_row_hash_count": citation_index_manifest["citation_row_hash_count"],
                "source_viewer_locator_count": citation_index_manifest["source_viewer_locator_count"],
                "source_reference_present": any(bool(item.get("source_reference")) for item in citation_index),
                "copy_safe_citation_count": coverage_profile["copy_safe_citation_count"],
                "source_hash_present_count": coverage_profile["source_hash_present_count"],
                "parser_version_present_count": coverage_profile["parser_version_present_count"],
                "exhibit_numbering_ui": False,
                "source_hash_completeness_validation": False,
                "report_citation_report_grade_validation_plan_present": True,
                "report_citation_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
                "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
                "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
            },
        ),
    }


def build_report_citation_coverage_profile(citation_index: Sequence[Mapping[str, object]]) -> dict[str, object]:
    source_records = [item for item in citation_index if item.get("role") == "source-record"]
    review_records = [item for item in citation_index if item.get("role") == "review-decision"]
    source_reference_count = sum(1 for item in source_records if isinstance(item.get("source_reference"), Mapping) and item.get("source_reference"))
    source_hash_count = sum(
        1
        for item in source_records
        if citation_source_reference_has_hash(item.get("source_reference") if isinstance(item.get("source_reference"), Mapping) else {})
    )
    parser_version_count = sum(
        1
        for item in source_records
        if isinstance(item.get("source_reference"), Mapping) and bool(item.get("source_reference", {}).get("parser_version"))
    )
    copy_safe_count = sum(1 for item in citation_index if item.get("copy_safe_citation"))
    incomplete = [
        str(item.get("citation_id") or "")
        for item in source_records
        if not (
            isinstance(item.get("source_reference"), Mapping)
            and item.get("source_reference")
            and citation_source_reference_has_hash(item.get("source_reference"))
            and item.get("source_reference", {}).get("parser_version")
        )
    ]
    return {
        "profile_version": "report-citation-coverage-profile-v1",
        "commercial_gap_ids": ["#64"],
        "citation_count": len(citation_index),
        "review_decision_count": len(review_records),
        "source_record_count": len(source_records),
        "source_reference_count": source_reference_count,
        "source_hash_present_count": source_hash_count,
        "parser_version_present_count": parser_version_count,
        "copy_safe_citation_count": copy_safe_count,
        "citation_row_hash_count": sum(1 for item in citation_index if item.get("citation_row_hash")),
        "source_viewer_locator_count": sum(1 for item in citation_index if item.get("source_viewer_locator")),
        "incomplete_source_record_citation_ids": incomplete[:50],
        "source_reference_complete": source_reference_count == len(source_records) if source_records else True,
        "source_hash_complete": source_hash_count == len(source_records) if source_records else True,
        "parser_version_complete": parser_version_count == len(source_records) if source_records else True,
        "report_use_warning": "Incomplete source hashes or parser versions must be resolved before final report/court exhibit use.",
    }


def attach_citation_row_hash(citation: Mapping[str, object]) -> dict[str, object]:
    row = dict(citation)
    row_core = {
        "citation_id": str(row.get("citation_id") or ""),
        "role": str(row.get("role") or ""),
        "target_type": str(row.get("target_type") or ""),
        "target_id": str(row.get("target_id") or ""),
        "path": str(row.get("path") or ""),
        "source_hash_status": str(row.get("source_hash_status") or ""),
        "parser_version_status": str(row.get("parser_version_status") or ""),
        "copy_safe_citation": str(row.get("copy_safe_citation") or ""),
    }
    row["citation_row_hash"] = stable_payload_sha256(row_core)
    return row


def report_citation_source_viewer_locator(*, citation_id: str, role: str, item: Mapping[str, object]) -> dict[str, object]:
    source_reference = item.get("source_reference") if isinstance(item.get("source_reference"), Mapping) else {}
    upstream_locator = (
        dict(source_reference.get("source_viewer_locator"))
        if isinstance(source_reference.get("source_viewer_locator"), Mapping)
        else {}
    )
    return {
        "viewer": "report-citation-source",
        "open_action": "open-report-citation",
        "citation_id": citation_id,
        "role": role,
        "target_type": str(item.get("target_type") or ""),
        "target_id": str(item.get("target_id") or ""),
        "path": str(source_reference.get("path") or item.get("path") or ""),
        "parser": str(source_reference.get("parser") or ""),
        "parser_version": str(source_reference.get("parser_version") or ""),
        "upstream_source_viewer_locator": upstream_locator,
        "parser_manifest_hashes": dict(source_reference.get("parser_manifest_hashes"))
        if isinstance(source_reference.get("parser_manifest_hashes"), Mapping)
        else {},
    }


def build_report_citation_index_manifest(citation_index: Sequence[Mapping[str, object]]) -> dict[str, object]:
    citation_rows = []
    for citation in citation_index:
        source_reference = citation.get("source_reference") if isinstance(citation.get("source_reference"), Mapping) else {}
        locator = citation.get("source_viewer_locator") if isinstance(citation.get("source_viewer_locator"), Mapping) else {}
        citation_rows.append(
            {
                "citation_id": str(citation.get("citation_id") or ""),
                "role": str(citation.get("role") or ""),
                "target_type": str(citation.get("target_type") or ""),
                "target_id": str(citation.get("target_id") or ""),
                "citation_row_hash": str(citation.get("citation_row_hash") or ""),
                "source_hash_status": str(citation.get("source_hash_status") or ""),
                "parser_version_status": str(citation.get("parser_version_status") or ""),
                "source_hash_present": citation_source_reference_has_hash(source_reference),
                "parser_version_present": bool(source_reference.get("parser_version")),
                "source_viewer_locator": dict(locator),
            }
        )
    manifest_core: dict[str, object] = {
        "manifest_version": "report-citation-index-manifest-v1",
        "item_number": 64,
        "commercial_gap_ids": ["#64"],
        "citation_count": len(citation_index),
        "review_decision_count": sum(1 for item in citation_index if item.get("role") == "review-decision"),
        "source_record_count": sum(1 for item in citation_index if item.get("role") == "source-record"),
        "citation_row_hash_count": sum(1 for item in citation_rows if item.get("citation_row_hash")),
        "source_viewer_locator_count": sum(1 for item in citation_rows if item.get("source_viewer_locator")),
        "source_hash_present_count": sum(1 for item in citation_rows if item.get("source_hash_present")),
        "parser_version_present_count": sum(1 for item in citation_rows if item.get("parser_version_present")),
        "citation_rows": citation_rows,
        "citation_rows_head_hash": stable_payload_sha256(citation_rows),
        "report_use_boundary": "citation index is a report navigation and source-reference manifest, not a court exhibit package by itself",
        "blockers": [
            "citation-index-depends-on-imported-source-reference-completeness",
            "analyst-must-verify-source-hashes-parser-confidence-and-review-history-before-report-use",
            "trusted-citation-index-diff-is-required-before-commercial-claim",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def build_report_citation_report_grade_validation_plan(
    *,
    citation_index: Sequence[Mapping[str, object]],
    coverage_profile: Mapping[str, object],
    citation_index_manifest: Mapping[str, object],
    plan_context: str,
) -> dict[str, object]:
    citation_index = list(citation_index)
    ready_slots = [
        {
            "slot_id": "report-citation-review-source-pairs",
            "status": "complete",
            "evidence": {
                "review_decision_count": int(citation_index_manifest.get("review_decision_count") or 0),
                "source_record_count": int(citation_index_manifest.get("source_record_count") or 0),
            },
        },
        {
            "slot_id": "report-citation-copy-safe-strings",
            "status": "complete",
            "evidence": {"copy_safe_citation_count": int(coverage_profile.get("copy_safe_citation_count") or 0)},
        },
        {
            "slot_id": "report-citation-row-hashes",
            "status": "complete",
            "evidence": {"citation_row_hash_count": int(citation_index_manifest.get("citation_row_hash_count") or 0)},
        },
        {
            "slot_id": "report-citation-source-viewer-locators",
            "status": "complete",
            "evidence": {"source_viewer_locator_count": int(citation_index_manifest.get("source_viewer_locator_count") or 0)},
        },
        {
            "slot_id": "report-citation-source-reference-coverage-profile",
            "status": "complete",
            "evidence": {
                "source_reference_count": int(coverage_profile.get("source_reference_count") or 0),
                "source_hash_present_count": int(coverage_profile.get("source_hash_present_count") or 0),
                "parser_version_present_count": int(coverage_profile.get("parser_version_present_count") or 0),
            },
        },
        {
            "slot_id": "report-citation-index-manifest",
            "status": "complete",
            "evidence": {
                "manifest_version": citation_index_manifest.get("manifest_version"),
                "manifest_hash": citation_index_manifest.get("manifest_hash"),
                "citation_rows_head_hash": citation_index_manifest.get("citation_rows_head_hash"),
            },
        },
    ]
    blocking_slots = [
        {
            "slot_id": "report-citation-source-hash-completeness",
            "status": "external-required",
            "blocker": "source-hash-completeness-validation-required",
            "required_evidence": "trusted per-parser source-hash completeness matrix for every reported source row",
        },
        {
            "slot_id": "report-citation-parser-version-completeness",
            "status": "external-required",
            "blocker": "parser-version-completeness-validation-required",
            "required_evidence": "trusted parser-version completeness matrix covering every citation source row",
        },
        {
            "slot_id": "report-citation-trusted-index-diff",
            "status": "external-required",
            "blocker": "trusted-citation-index-diff-required",
            "required_evidence": "trusted citation-index manifest diff against an independently produced report checklist",
        },
        {
            "slot_id": "report-citation-exhibit-numbering-ui",
            "status": "external-required",
            "blocker": "exhibit-numbering-ui-required",
            "required_evidence": "analyst UI evidence for exhibit numbering, renumbering, and citation preservation",
        },
        {
            "slot_id": "report-citation-jurisdiction-template-review",
            "status": "external-required",
            "blocker": "jurisdiction-template-review-required",
            "required_evidence": "jurisdiction-specific citation wording/template review and signoff",
        },
        {
            "slot_id": "report-citation-reviewer-signoff-corpus",
            "status": "external-required",
            "blocker": "reviewer-signoff-corpus-required",
            "required_evidence": "reviewer signoff corpus proving citation text, source locators, hashes, and limitations are reproducible",
        },
    ]
    plan_core: dict[str, object] = {
        "profile_version": REPORT_CITATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 64,
        "commercial_gap_ids": ["#64"],
        "plan_context": plan_context,
        "citation_count": len(citation_index),
        "citation_index_manifest_hash": citation_index_manifest.get("manifest_hash"),
        "citation_coverage_profile_hash": stable_payload_sha256(dict(coverage_profile)),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes the citation manager report-verifiable as a triage/export index, but it is not a court exhibit package until the external-required slots are attached.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def copy_safe_report_citation(*, citation_id: str, role: str, item: Mapping[str, object]) -> str:
    source_reference = item.get("source_reference") if isinstance(item.get("source_reference"), Mapping) else {}
    hashes = source_reference.get("source_hashes") if isinstance(source_reference.get("source_hashes"), Mapping) else {}
    record_hashes = source_reference.get("record_hashes") if isinstance(source_reference.get("record_hashes"), Mapping) else {}
    sha256 = str(hashes.get("sha256") or record_hashes.get("sha256") or "")
    parser = str(source_reference.get("parser") or "")
    parser_version = str(source_reference.get("parser_version") or "")
    parts = [
        f"citation_id={citation_id}",
        f"role={role}",
        f"target={item.get('target_type', '')}:{item.get('target_id', '')}",
        f"title={item.get('title', '')}",
        f"path={source_reference.get('path') or item.get('path') or ''}",
    ]
    if sha256:
        parts.append(f"sha256={sha256}")
    if parser or parser_version:
        parts.append(f"parser={parser} {parser_version}".strip())
    return "; ".join(str(part) for part in parts if str(part).strip())


def build_citation_manager_trusted_diff(
    rapid_citations: Sequence[Mapping[str, object]],
    trusted_citations: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "citation-index-manifest",
) -> dict[str, object]:
    rapid_index = {citation_diff_key(item): citation_diff_value(item) for item in rapid_citations}
    trusted_index = {citation_diff_key(item): citation_diff_value(item) for item in trusted_citations}
    missing = sorted(key for key in trusted_index if key not in rapid_index)
    unexpected = sorted(key for key in rapid_index if key not in trusted_index)
    mismatched = [
        {"key": key, "rapid": rapid_index[key], "trusted": trusted_index[key]}
        for key in sorted(set(rapid_index).intersection(trusted_index))
        if rapid_index[key] != trusted_index[key]
    ]
    status = "pass" if not missing and not unexpected and not mismatched else "fail"
    return {
        "profile": "citation-manager-trusted-index-diff-v1",
        "item_number": 64,
        "trusted_tool": trusted_tool,
        "status": status,
        "rapid_count": len(rapid_index),
        "trusted_count": len(trusted_index),
        "missing": missing,
        "unexpected": unexpected,
        "mismatched": mismatched,
        "commercial_gap_ids": ["#64"],
        "commercial_claim_allowed": status == "pass",
    }


def citation_diff_key(item: Mapping[str, object]) -> str:
    return str(item.get("citation_id") or "")


def citation_diff_value(item: Mapping[str, object]) -> dict[str, object]:
    source_reference = item.get("source_reference")
    return {
        "role": str(item.get("role") or ""),
        "target_type": str(item.get("target_type") or ""),
        "target_id": str(item.get("target_id") or ""),
        "has_source_reference": isinstance(source_reference, Mapping) and bool(source_reference),
    }


def citation_manager_core_accuracy_gates(
    *,
    citation_count: int,
    has_source_reference: bool,
    trusted_diff: Mapping[str, object] | None = None,
    citation_index_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["citation count summary", "report-use verification warning"]
    if citation_count:
        satisfied.extend(["review citation IDs", "source-record citation IDs"])
    if has_source_reference:
        satisfied.append("source reference preserved")
    if citation_index_manifest and citation_index_manifest.get("manifest_hash"):
        satisfied.append("citation index manifest")
    if citation_index_manifest and int(citation_index_manifest.get("citation_row_hash_count") or 0) > 0:
        satisfied.append("citation row hashes")
    if citation_index_manifest and int(citation_index_manifest.get("source_viewer_locator_count") or 0) > 0:
        satisfied.append("citation source viewer locators")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("report citation report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("report citation report-grade ready slots")
    evidence_refs = [f"citation_count:{citation_count}", f"has_source_reference:{has_source_reference}"]
    if citation_index_manifest and citation_index_manifest.get("manifest_hash"):
        evidence_refs.append(f"citation_index_manifest_hash:{citation_index_manifest.get('manifest_hash', '')}")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        evidence_refs.append(
            f"report_citation_report_grade_validation_plan_hash:{report_grade_validation_plan.get('validation_plan_sha256', '')}"
        )
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted citation index diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            64,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]
