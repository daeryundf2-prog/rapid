"""Validation policy constants shared by the search analysis components."""

from __future__ import annotations

ANALYSIS_GAP_IDS = ["#46", "#47", "#48", "#49", "#50", "#51", "#52", "#60"]
ANALYSIS_NATIVE_CAPABILITIES = {
    "large_result_clustering": True,
    "entity_view_email_phone_ip_domain_hash_url": True,
    "structured_person_account_entity_hints": True,
    "bounded_relationship_graph": True,
    "search_result_timeline_correlation": True,
    "hypothesis_workbook_drafts": True,
    "search_hit_deduplication": True,
    "bounded_review_assignment_manifest": True,
    "bounded_ab_compare_candidate_sets": True,
    "full_case_reindex": False,
    "ml_semantic_clustering": False,
    "analyst_verified_entity_resolution": False,
    "multi_user_reviewer_assignment": False,
    "persistent_compare_notes": False,
    "court_ready_graph_layout": False,
}
ANALYSIS_REPORT_GRADE_BLOCKERS = [
    "analysis-derived-from-bounded-search-results-not-full-index",
    "entity-resolution-is-pattern-and-field-based-not-analyst-verified",
    "graph-edges-are-candidate-pivots-not-causal-proof",
    "timeline-events-need-source-parser-confidence-and-timezone-validation",
    "hypotheses-are-draft-review-aids-not-findings",
]
ANALYSIS_TRUSTED_DIFF_BLOCKERS = {
    46: "cluster-review-trusted-diff-required",
    47: "entity-review-trusted-diff-required",
    48: "graph-source-citation-trusted-diff-required",
    49: "timeline-known-answer-trusted-diff-required",
    50: "workbook-rubric-trusted-diff-required",
    60: "search-dedup-trusted-duplicate-manifest-required",
}
ANALYSIS_TRUSTED_DIFF_CHECKS = {
    46: "trusted cluster review diff pass",
    47: "trusted entity review diff pass",
    48: "trusted graph source-citation diff pass",
    49: "trusted timeline known-answer diff pass",
    50: "trusted workbook rubric diff pass",
    60: "trusted duplicate manifest diff pass",
}
ANALYSIS_TRUSTED_TOOLS = {
    "hand-labeled-cluster-review",
    "analyst-entity-review",
    "graph-source-citation-review",
    "timeline-known-answer",
    "workbook-rubric-review",
    "duplicate-manifest-review",
    "dedup-suppression-review",
    "case-db-review-export",
    "independent-review-export",
}


def component_report_grade_assessment(gap_id: str, component: str) -> dict[str, object]:
    return {
        "component": component,
        "status": "triage-only-validation-required",
        "commercial_gap_ids": [gap_id],
        "ready_for_court_report": False,
        "blockers": list(ANALYSIS_REPORT_GRADE_BLOCKERS),
    }
