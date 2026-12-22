"""Functional reporting profiles of items 21 to 24."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ...independent_reference import not_validated
from ..constants import FUNCTIONAL_REPORTING_BATCH_ID
from ..helpers import nested_mapping_str
from .candidate_citations import build_report_citation_workflow_summary
from .warning_display import build_report_warning_display_summary


def build_functional_reporting_profiles(
    *,
    items: Sequence[Mapping[str, object]],
    citation_index: Sequence[Mapping[str, object]],
    validation_warning_count: int,
    legal_limitation_count: int,
    report_generation_package: Mapping[str, object],
    court_exhibit_package: Mapping[str, object],
) -> dict[str, object]:
    item_count = len(items)
    review_citation_count = sum(1 for item in items if item.get("review_citation_id"))
    source_citation_count = sum(1 for item in items if item.get("target_citation_id"))
    source_reference_count = sum(1 for item in items if item.get("source_reference"))
    provenance_count = sum(1 for item in items if isinstance(item.get("provenance"), Mapping))
    validation_assessment_count = sum(1 for item in items if isinstance(item.get("validation_assessment"), Mapping))
    limitation_assessment_count = sum(1 for item in items if isinstance(item.get("legal_limitations_assessment"), Mapping))
    citation_profiles = [
        item.get("report_citation_profile")
        for item in items
        if isinstance(item.get("report_citation_profile"), Mapping)
    ]
    citation_profile_summary = build_report_citation_workflow_summary(items)
    warning_display_summary = build_report_warning_display_summary(items)
    profiles = [
        build_functional_reporting_profile(
            item_number=21,
            component="citation-manager-user-workflow",
            status="implemented-usable-validation-required",
            controls={
                "selected_item_count": item_count,
                "citation_index_count": len(citation_index),
                "review_citation_count": review_citation_count,
                "source_citation_count": source_citation_count,
                "source_reference_count": source_reference_count,
                "source_reference_complete": source_reference_count >= item_count if item_count else True,
                "report_candidate_profile_count": len(citation_profiles),
                "ready_for_report_export_count": citation_profile_summary["ready_for_report_export_count"],
                "source_path_count": citation_profile_summary["source_path_count"],
                "source_hash_present_count": citation_profile_summary["source_hash_present_count"],
                "parser_identity_count": citation_profile_summary["parser_identity_count"],
                "source_locator_count": citation_profile_summary["source_locator_count"],
                "confidence_count": citation_profile_summary["confidence_count"],
                "legal_limitation_count": citation_profile_summary["legal_limitation_count"],
                "blocker_count": citation_profile_summary["blocker_count"],
            },
            blockers=[
                "trusted-citation-index-diff-is-required-before-commercial-claim",
                "external-exhibit-numbering-signoff-not-attached",
                *citation_profile_summary["unique_blockers"],
            ],
            recommended_actions=[
                "Use the citation index as the report source-of-truth for every selected item.",
                "Verify review citation, source citation, path, and source hash before final report release.",
                "Open each report candidate profile and resolve item-level blockers before exhibit packaging.",
            ],
        ),
        build_functional_reporting_profile(
            item_number=22,
            component="report-generation-user-workflow",
            status="implemented-usable-validation-required",
            controls={
                "json_case_export": True,
                "case_db_markdown_document": bool(report_generation_package.get("markdown_document")),
                "case_db_report_manifest": bool(
                    isinstance(report_generation_package.get("manifest"), Mapping)
                    and report_generation_package.get("manifest", {}).get("manifest_hash")
                ),
                "case_db_hash_bundle": bool(report_generation_package.get("hash_bundle_sha256")),
                "report_generation_manifest_hash": str(
                    report_generation_package.get("manifest", {}).get("manifest_hash")
                    if isinstance(report_generation_package.get("manifest"), Mapping)
                    else ""
                ),
                "bounded_export_limit": 5000,
                "selected_item_count": item_count,
                "review_status_counts_recorded": True,
                "verification_status_counts_recorded": True,
                "markdown_report_available_via_run_report_export": True,
                "docx_pdf_requires_external_renderer": True,
            },
            blockers=[
                "docx-pdf-layout-render-validation-not-attached",
                "external-report-template-approval-required-before-court-use",
            ],
            recommended_actions=[
                "Generate the Case DB report export with the final evidence selection.",
                "Attach layout-verified Markdown/PDF/DOCX output only after renderer smoke tests pass.",
            ],
        ),
        build_functional_reporting_profile(
            item_number=23,
            component="court-exhibit-package-readiness",
            status="implemented-package-manifest-validation-required",
            controls={
                "court_exhibit_manifest": bool(
                    isinstance(court_exhibit_package.get("manifest"), Mapping)
                    and court_exhibit_package.get("manifest", {}).get("manifest_hash")
                ),
                "court_exhibit_manifest_hash": str(
                    court_exhibit_package.get("manifest", {}).get("manifest_hash")
                    if isinstance(court_exhibit_package.get("manifest"), Mapping)
                    else ""
                ),
                "court_exhibit_package_hash": str(court_exhibit_package.get("package_hash") or ""),
                "exhibit_count": nested_mapping_str(court_exhibit_package, "manifest", "exhibit_count"),
                "citation_index": bool(citation_index),
                "selected_items": item_count,
                "provenance_rows": provenance_count,
                "audit_chain_available": True,
                "custody_and_hash_workflows_available": True,
                "external_signature_slot": True,
                "external_signature_attached": False,
            },
            blockers=[
                "external-signature-or-notarization-evidence-not-attached",
                "independent-court-exhibit-package-review-not-attached",
            ],
            recommended_actions=[
                "Bundle selected items, citation index, custody, hash, audit, and reproducibility manifests together.",
                "Apply external signing/notarization outside the local tool before evidence submission.",
            ],
        ),
        build_functional_reporting_profile(
            item_number=24,
            component="validation-warning-user-experience",
            status="implemented-usable-validation-required",
            controls={
                "validation_assessment_count": validation_assessment_count,
                "warning_display_profile_count": warning_display_summary["profile_count"],
                "warning_state_counts": warning_display_summary["state_counts"],
                "warning_badge_counts": warning_display_summary["badge_counts"],
                "validation_required_count": warning_display_summary["validation_required_count"],
                "external_evidence_needed_count": warning_display_summary["external_evidence_needed_count"],
                "report_grade_candidate_count": warning_display_summary["report_grade_candidate_count"],
                "validation_warning_count": validation_warning_count,
                "legal_limitation_count": legal_limitation_count,
                "legal_limitation_assessment_count": limitation_assessment_count,
                "warnings_attached_to_each_report_item": validation_assessment_count >= item_count if item_count else True,
                "limitations_attached_to_each_report_item": limitation_assessment_count >= item_count if item_count else True,
            },
            blockers=[
                "trusted-validation-warning-checklist-diff-missing",
                "trusted-legal-limitation-wording-diff-missing",
            ],
            recommended_actions=[
                "Keep validation and legal limitation warnings visible next to every report candidate.",
                "Do not allow final report language to hide parser confidence or unsupported-artifact limits.",
            ],
        ),
    ]
    return {
        "batch_id": FUNCTIONAL_REPORTING_BATCH_ID,
        "item_numbers": [21, 22, 23, 24],
        "status": "implemented-usable-validation-required",
        "profile_count": len(profiles),
        "profiles": profiles,
        "blockers": sorted({blocker for profile in profiles for blocker in profile.get("blockers", [])}),
        "ready_for_commercial_claim": False,
    }


def build_functional_reporting_profile(
    *,
    item_number: int,
    component: str,
    status: str,
    controls: Mapping[str, object],
    blockers: Sequence[str],
    recommended_actions: Sequence[str],
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_REPORTING_BATCH_ID,
        "item_number": item_number,
        "gap_id": f"#{item_number}",
        "component": component,
        "status": status,
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": dict(controls),
        "blockers": list(blockers),
        "recommended_actions": list(recommended_actions),
        "validation_evidence": [
            "case-db-export-schema-emits-functional-profile",
            "unit-test-asserts-user-visible-profile-contract",
        ],
    }
