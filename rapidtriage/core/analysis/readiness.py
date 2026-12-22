"""Reportability evidence and analyst profile of an analysis run."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence

from ..report_grade import as_mapping, validation_plan_fields
from .clusters import MAX_CLUSTER_REPRESENTATIVES
from .entities import MAX_ENTITY_MATCH_REFERENCES
from .graph import MAX_GRAPH_MATCH_NODES
from .policy import (
    ANALYSIS_GAP_IDS,
    ANALYSIS_NATIVE_CAPABILITIES,
    ANALYSIS_REPORT_GRADE_BLOCKERS,
    ANALYSIS_TRUSTED_DIFF_BLOCKERS,
    ANALYSIS_TRUSTED_TOOLS,
)

_COMPONENTS: dict[str, tuple[str, str, str]] = {
    "cluster": ("#46", "clusters", "cluster_count"),
    "entity": ("#47", "entities", "entity_count"),
    "graph": ("#48", "graph_edges", "edge_count"),
    "timeline": ("#49", "timeline_events", "event_count"),
    "workbook": ("#50", "hypotheses", "hypothesis_count"),
}
_FAILED_CHECKS_BY_ITEM: dict[str, tuple[str, ...]] = {
    "#46": ("persistent-cluster-review-state", "near-duplicate-text-media-clustering"),
    "#47": ("analyst-verified-entity-resolution", "entity-merge-split-workflow"),
    "#48": ("interactive-graph-canvas", "server-side-graph-paging", "saved-graph-layouts"),
    "#49": ("full-case-timeline-join", "timezone-skew-validation", "cursor-paged-timeline"),
    "#50": ("editable-persistent-workbook", "evidence-attachment-workflow", "workbook-version-history"),
    "#51": ("role-based-review-queues", "multi-user-review-conflict-handling", "trusted-review-log-diff"),
    "#52": ("web-three-pane-compare-ui", "persistent-compare-notes", "trusted-expected-diff-manifest"),
}


def analysis_commercial_uplift_evidence(
    *,
    matches: Sequence[Mapping[str, object]],
    clusters: Mapping[str, object],
    entities: Mapping[str, object],
    graph: Mapping[str, object],
    timeline: Mapping[str, object],
    workbook: Mapping[str, object],
    review_workflow_manifest: Mapping[str, object],
    core_accuracy_gates: Sequence[Mapping[str, object]],
    report_grade: Mapping[str, object],
    max_clusters: int,
    max_entities: int,
    max_graph_edges: int,
    max_timeline_events: int,
    trusted_diffs: Mapping[int, Mapping[str, object]] | None = None,
) -> dict[str, object]:
    passed_by_item = {
        str(gate.get("gap_id")): list(gate.get("satisfied_checks") or [])
        for gate in core_accuracy_gates
        if str(gate.get("gap_id")) in ANALYSIS_GAP_IDS
    }
    components = {"cluster": clusters, "entity": entities, "graph": graph, "timeline": timeline, "workbook": workbook}
    summaries = {name: as_mapping(component.get("summary")) for name, component in components.items()}
    citations = {name: as_mapping(component.get(f"{name}_citation_manifest")) for name, component in components.items()}
    plans = {
        name: as_mapping(component.get(f"{name}_report_grade_validation_plan")) for name, component in components.items()
    }
    review_summary = as_mapping(review_workflow_manifest.get("summary"))
    failed_by_item = {item_id: list(checks) for item_id, checks in _FAILED_CHECKS_BY_ITEM.items()}
    trusted_diffs = trusted_diffs or {}
    trusted_diff_blockers = [
        blocker
        for number, blocker in ANALYSIS_TRUSTED_DIFF_BLOCKERS.items()
        if trusted_diffs.get(number, {}).get("status") != "pass"
    ]
    for name, plan in plans.items():
        if plan:
            passed = passed_by_item.setdefault(_COMPONENTS[name][0], [])
            passed.append(f"{name} report-grade validation plan")
            if int(plan.get("ready_slot_count") or 0) >= 6:
                passed.append(f"{name} report-grade ready slots")
    if review_workflow_manifest:
        for item_id, _label, _field in _COMPONENTS.values():
            passed_by_item.setdefault(item_id, []).append("analysis review workflow manifest")
        passed_by_item.setdefault("#51", []).extend(
            [
                "bounded assignment queue emitted",
                "assignment source viewer locators",
                "case-db review state contract",
            ]
        )
        passed_by_item.setdefault("#52", []).extend(
            [
                "A/B/C compare candidate sets",
                "compare candidate source locators",
                "compare handoff limitations",
            ]
        )
    source_refs = [f"matches:{len(matches)}"]
    for name, (_item_id, label, field) in _COMPONENTS.items():
        source_refs += [
            f"{label}:{summaries[name].get(field, 0)}",
            f"{name}_citation_manifest_sha256:{citations[name].get('manifest_sha256', '')}",
            f"{name}_report_grade_validation_plan_sha256:{plans[name].get('validation_plan_sha256', '')}",
        ]
    source_refs.append(f"analysis_review_workflow_manifest_sha256:{review_workflow_manifest.get('manifest_sha256', '')}")
    return {
        "batch_id": "commercial-uplift-046-052-060",
        "item_numbers": [46, 47, 48, 49, 50, 51, 52, 60],
        "implementation_track": "search-analysis-ux-gates",
        "source_refs": source_refs,
        "reportability_decision": analysis_reportability_decision(
            report_grade=report_grade,
            failed_by_item=failed_by_item,
            summaries=summaries,
            validation_plans=plans,
            review_workflow_manifest=review_workflow_manifest,
            trusted_diff_blockers=trusted_diff_blockers,
        ),
        "passed_validation_check_ids_by_item": passed_by_item,
        "failed_validation_check_ids_by_item": failed_by_item,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "trusted_diffs": {
            str(number): dict(trusted_diffs.get(number, {}))
            if trusted_diffs.get(number)
            else {
                "status": "missing",
                "blocker_id": ANALYSIS_TRUSTED_DIFF_BLOCKERS[number],
                "required_tools": sorted(ANALYSIS_TRUSTED_TOOLS),
            }
            for number in range(46, 51)
        },
        "trusted_diff_blockers": trusted_diff_blockers,
        "large_data_controls": {
            "max_clusters": max_clusters,
            "max_entities": max_entities,
            "max_graph_match_nodes": MAX_GRAPH_MATCH_NODES,
            "max_graph_edges": max_graph_edges,
            "max_timeline_events": max_timeline_events,
            "max_cluster_representatives": MAX_CLUSTER_REPRESENTATIVES,
            "max_entity_match_references": MAX_ENTITY_MATCH_REFERENCES,
            **_component_controls(components, summaries, citations, plans),
            "analysis_review_workflow_manifest_present": bool(review_workflow_manifest),
            "analysis_review_workflow_manifest_hash": str(review_workflow_manifest.get("manifest_sha256") or ""),
            "review_assignment_queue_count": int(review_summary.get("assignment_queue_count") or 0),
            "review_assignment_queue_cap": int(review_summary.get("assignment_queue_cap") or 0),
            "compare_candidate_set_count": int(review_summary.get("compare_candidate_set_count") or 0),
            "compare_candidate_set_cap": int(review_summary.get("compare_candidate_set_cap") or 0),
            "bounded_review_assignment_manifest": ANALYSIS_NATIVE_CAPABILITIES["bounded_review_assignment_manifest"],
            "bounded_ab_compare_candidate_sets": ANALYSIS_NATIVE_CAPABILITIES["bounded_ab_compare_candidate_sets"],
            "persistent_review_state": False,
            "full_case_reindex": False,
        },
        "reporting_status": "triage-only-validation-required",
    }


def _component_controls(
    components: Mapping[str, Mapping[str, object]],
    summaries: Mapping[str, Mapping[str, object]],
    citations: Mapping[str, Mapping[str, object]],
    plans: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    """Caps, manifests and review-queue sizes of the five analysis components."""
    clusters = as_mapping(components["cluster"].get("cluster_review_profile"))
    entities = as_mapping(components["entity"].get("entity_review_profile"))
    graph = as_mapping(components["graph"].get("graph_interaction_profile"))
    timeline = as_mapping(components["timeline"].get("timeline_correlation_profile"))
    workbook = as_mapping(components["workbook"].get("workbook_review_profile"))

    def manifest_fields(name: str) -> dict[str, object]:
        return {
            f"{name}_citation_manifest_present": bool(citations[name]),
            f"{name}_citation_manifest_hash": str(citations[name].get("manifest_sha256") or ""),
            **validation_plan_fields(name, plans[name]),
        }

    return {
        "cluster_truncated": bool(summaries["cluster"].get("truncated")),
        "cluster_review_profile_present": bool(clusters),
        **manifest_fields("cluster"),
        "cluster_citation_entry_count": int(citations["cluster"].get("cluster_entry_count") or 0),
        "cluster_representative_citation_count": int(citations["cluster"].get("representative_citation_count") or 0),
        "cluster_review_queue_count": int(clusters.get("review_queue_count") or 0),
        "high_volume_cluster_count": int(clusters.get("high_volume_cluster_count") or 0),
        "representative_first_cluster_review": bool(clusters.get("representative_first_review")),
        "entity_truncated": bool(summaries["entity"].get("truncated")),
        "entity_review_profile_present": bool(entities),
        **manifest_fields("entity"),
        "entity_citation_entry_count": int(citations["entity"].get("entity_entry_count") or 0),
        "entity_match_citation_count": int(citations["entity"].get("match_citation_count") or 0),
        "entity_review_queue_count": int(entities.get("review_queue_count") or 0),
        "merge_split_candidate_count": int(entities.get("merge_split_candidate_count") or 0),
        "analyst_verified_entity_resolution": bool(entities.get("analyst_verified_entity_resolution")),
        "persistent_entity_review_state": bool(entities.get("persistent_entity_review_state")),
        "graph_truncated": bool(summaries["graph"].get("truncated")),
        "graph_interaction_profile_present": bool(graph),
        **manifest_fields("graph"),
        "graph_citation_edge_count": int(citations["graph"].get("edge_citation_count") or 0),
        "graph_source_viewer_locator_count": int(citations["graph"].get("source_viewer_locator_count") or 0),
        "graph_filter_count": len(graph.get("available_filters") or []),
        "graph_edge_page_count": int(graph.get("edge_page_count") or 0),
        "graph_saved_layout_supported": bool(graph.get("saved_layout_supported")),
        "timeline_truncated": bool(summaries["timeline"].get("truncated")),
        "timeline_correlation_profile_present": bool(timeline),
        **manifest_fields("timeline"),
        "timeline_event_citation_count": int(citations["timeline"].get("event_citation_count") or 0),
        "timeline_source_viewer_locator_count": int(citations["timeline"].get("source_viewer_locator_count") or 0),
        "timeline_event_page_count": int(timeline.get("event_page_count") or 0),
        "timeline_missing_timezone_count": int(timeline.get("missing_timezone_count") or 0),
        "timeline_clock_skew_overlay_supported": bool(timeline.get("clock_skew_overlay_supported")),
        "workbook_review_profile_present": bool(workbook),
        **manifest_fields("workbook"),
        "workbook_hypothesis_citation_count": int(citations["workbook"].get("hypothesis_citation_count") or 0),
        "workbook_evidence_cluster_ref_count": int(citations["workbook"].get("evidence_cluster_ref_count") or 0),
        "workbook_review_queue_count": int(workbook.get("review_queue_count") or 0),
        "workbook_evidence_attachment_count": int(workbook.get("evidence_attachment_count") or 0),
        "workbook_version_history_supported": bool(workbook.get("version_history_supported")),
    }


def analysis_reportability_decision(
    *,
    report_grade: Mapping[str, object],
    failed_by_item: Mapping[str, Sequence[str]],
    summaries: Mapping[str, Mapping[str, object]],
    validation_plans: Mapping[str, Mapping[str, object]],
    review_workflow_manifest: Mapping[str, object],
    trusted_diff_blockers: Sequence[str],
) -> dict[str, object]:
    blockers = {str(item) for item in report_grade.get("blockers", []) if str(item)}
    for item_id, checks in failed_by_item.items():
        blockers.update(f"{item_id}:{check}" for check in checks)
    if not ANALYSIS_NATIVE_CAPABILITIES["full_case_reindex"]:
        blockers.add("full-case-reindex-not-available")
    if not ANALYSIS_NATIVE_CAPABILITIES["analyst_verified_entity_resolution"]:
        blockers.add("analyst-verified-entity-resolution-not-available")
    if not ANALYSIS_NATIVE_CAPABILITIES["multi_user_reviewer_assignment"]:
        blockers.add("multi-user-reviewer-assignment-not-available")
    if not ANALYSIS_NATIVE_CAPABILITIES["persistent_compare_notes"]:
        blockers.add("persistent-compare-notes-not-available")
    blockers.update(trusted_diff_blockers)
    review_summary = as_mapping(review_workflow_manifest.get("summary"))
    output_counts = {
        label: int(summaries[name].get(field) or 0) for name, (_item_id, label, field) in _COMPONENTS.items()
    }
    decision: dict[str, object] = {
        "profile_version": "search-analysis-reportability-decision-v1",
        "commercial_gap_ids": ["#46", "#47", "#48", "#49", "#50"],
        "decision": "do-not-report-search-analysis-as-reviewed-findings",
        "allowed_use": "bounded-search-analysis-triage-pivot",
        "blockers": sorted(blockers),
        "ready_for_court_report": False,
        "review_output_counts": {
            **output_counts,
            "assignment_queue": int(review_summary.get("assignment_queue_count") or 0),
            "compare_candidate_sets": int(review_summary.get("compare_candidate_set_count") or 0),
        },
        "analysis_review_workflow_manifest_present": bool(review_workflow_manifest),
        "analysis_review_workflow_manifest_hash": str(review_workflow_manifest.get("manifest_sha256") or ""),
    }
    for name, plan in validation_plans.items():
        decision.update(validation_plan_fields(name, plan))
    decision["required_before_report"] = [
        "persist analyst review state for clusters, entity merge/split decisions, graph layouts, and workbook hypotheses",
        "validate graph and timeline joins against full-case indexed source rows with timezone and parser-confidence evidence",
        "attach report citations to verified source rows before promoting any draft hypothesis to a finding",
        "attach passing trusted review diffs for clusters, entities, graph citations, timeline order, and workbook hypotheses",
        "persist reviewer assignment state and compare notes before treating the review workflow manifest as final review history",
    ]
    return decision


def analysis_report_grade_assessment() -> dict[str, object]:
    return {
        "status": "triage-only-validation-required",
        "commercial_gap_ids": ANALYSIS_GAP_IDS,
        "ready_for_court_report": False,
        "blockers": list(ANALYSIS_REPORT_GRADE_BLOCKERS),
        "recommended_validation": [
            "Validate clusters, entities, graph edges, and timeline anchors against source rows before report inclusion.",
            "Document analyst review decisions in the case workbook/bookmark workflow before treating hypotheses as findings.",
        ],
    }


def analysis_analyst_review_profile(
    *,
    matches: Sequence[Mapping[str, object]],
    clusters: Mapping[str, object],
    entities: Mapping[str, object],
    graph: Mapping[str, object],
    timeline: Mapping[str, object],
    workbook: Mapping[str, object],
    deduplication: Mapping[str, object],
    review_workflow_manifest: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    cluster_summary = as_mapping(clusters.get("summary"))
    entity_summary = as_mapping(entities.get("summary"))
    graph_summary = as_mapping(graph.get("summary"))
    timeline_summary = as_mapping(timeline.get("summary"))
    workbook_summary = as_mapping(workbook.get("summary"))
    dedup_summary = as_mapping(deduplication.get("summary"))
    dedup_validation_plan = as_mapping(deduplication.get("search_dedup_report_grade_validation_plan"))
    review_workflow_summary = as_mapping(review_workflow_manifest.get("summary"))
    source_counts = Counter(str(match.get("source") or "unknown") for match in matches)
    top_sources = [
        {"source": source, "match_count": count}
        for source, count in source_counts.most_common(10)
    ]
    return {
        "profile_version": "analysis-analyst-review-profile-v1",
        "gap_ids": ANALYSIS_GAP_IDS,
        "artifact_type": "search-analysis-workbench",
        "severity": "high" if matches else "medium",
        "summary": (
            f"matches={len(matches)} clusters={cluster_summary.get('cluster_count', 0)} "
            f"entities={entity_summary.get('entity_count', 0)} "
            f"graph_edges={graph_summary.get('edge_count', 0)} "
            f"timeline_events={timeline_summary.get('event_count', 0)}"
        ),
        "evidence_interpretation": "Bounded search-derived clustering/entity/graph/timeline/workbook review routing",
        "not_proof_of": [
            "full-case reindex",
            "analyst-verified identity resolution",
            "causal relationship proof",
            "timezone or clock-skew validated timeline",
            "final investigative findings",
        ],
        "analyst_questions": [
            "Which clusters have enough representative hits to review first?",
            "Which entities need merge/split decisions before reporting?",
            "Which graph edges need source-row citation review?",
            "Which timeline anchors need timezone/skew and parser-confidence validation?",
            "Which workbook hypotheses should be converted to reviewed evidence items?",
        ],
        "primary_pivots": [
            f"top_source:{item['source']}={item['match_count']}"
            for item in top_sources[:5]
        ],
        "source_field_values": {
            "match_count": len(matches),
            "cluster_count": int(cluster_summary.get("cluster_count") or 0),
            "entity_count": int(entity_summary.get("entity_count") or 0),
            "graph_node_count": int(graph_summary.get("node_count") or 0),
            "graph_edge_count": int(graph_summary.get("edge_count") or 0),
            "timeline_event_count": int(timeline_summary.get("event_count") or 0),
            "workbook_hypothesis_count": int(workbook_summary.get("hypothesis_count") or 0),
            "duplicate_group_count": int(dedup_summary.get("duplicate_group_count") or 0),
            "assignment_queue_count": int(review_workflow_summary.get("assignment_queue_count") or 0),
            "compare_candidate_set_count": int(review_workflow_summary.get("compare_candidate_set_count") or 0),
            "analysis_review_workflow_manifest_hash": str(review_workflow_manifest.get("manifest_sha256") or ""),
            "dedup_report_grade_validation_plan_hash": str(
                dedup_validation_plan.get("validation_plan_sha256") or ""
            ),
            "dedup_report_grade_ready_slot_count": int(dedup_validation_plan.get("ready_slot_count") or 0),
            "dedup_report_grade_blocking_slot_count": int(dedup_validation_plan.get("blocking_slot_count") or 0),
            "top_sources": top_sources,
        },
        "review_entrypoints": [
            {"view": "clusters", "json_pointer": "/analysis/clusters/cluster_review_profile"},
            {"view": "entities", "json_pointer": "/analysis/entities/entity_review_profile"},
            {"view": "graph", "json_pointer": "/analysis/graph/graph_interaction_profile"},
            {"view": "timeline", "json_pointer": "/analysis/timeline/timeline_correlation_profile"},
            {"view": "workbook", "json_pointer": "/analysis/workbook/workbook_review_profile"},
            {"view": "deduplication", "json_pointer": "/analysis/deduplication/dedup_review_profile"},
            {"view": "review-workflow", "json_pointer": "/analysis/analysis_review_workflow_manifest"},
        ],
        "correlation_targets": [
            "source viewer row verification",
            "case review marks and evidence tray",
            "entity merge/split workflow",
            "timeline timezone/clock-skew validation",
            "trusted analysis rubric diff",
        ],
        "risk_tags": ["analysis-validation-required", "bounded-search-result-derived"],
        "validation_required": True,
        "report_grade_ready": False,
        "commercial_blockers": list(report_grade.get("blockers", ANALYSIS_REPORT_GRADE_BLOCKERS)),
        "report_guidance": "Treat analysis output as a review-routing layer; report only source-verified rows with saved review decisions and citations.",
    }
