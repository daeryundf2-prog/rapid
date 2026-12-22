"""Assembly of the search analysis payload."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .accuracy_gates import analysis_core_accuracy_gates
from .clusters import build_result_clusters
from .correlated_timeline import build_correlated_timeline
from .deduplication import build_search_hit_deduplication
from .entities import build_entity_view
from .graph import build_relationship_graph
from .policy import ANALYSIS_GAP_IDS, ANALYSIS_NATIVE_CAPABILITIES
from .readiness import (
    analysis_analyst_review_profile,
    analysis_commercial_uplift_evidence,
    analysis_report_grade_assessment,
)
from .review_workflow import build_analysis_review_workflow_manifest
from .workbook import build_hypothesis_workbook


def build_search_analysis(
    matches: Sequence[Mapping[str, object]],
    keywords: Sequence[str],
    *,
    max_clusters: int = 25,
    max_entities: int = 200,
    max_graph_edges: int = 350,
    max_timeline_events: int = 500,
    trusted_diffs: Mapping[int, Mapping[str, object]] | None = None,
) -> dict[str, object]:
    """Build bounded analyst pivots for large search result sets.

    The output is deliberately evidence-light: it links back to match indices and
    source pointers instead of duplicating rows, keeping large cases responsive.
    """
    normalized_matches = [dict(match) for match in matches]
    clusters = build_result_clusters(normalized_matches, max_clusters=max_clusters)
    entities = build_entity_view(normalized_matches, max_entities=max_entities)
    timeline = build_correlated_timeline(normalized_matches, max_events=max_timeline_events)
    graph = build_relationship_graph(
        normalized_matches,
        entities=entities["entities"],
        max_edges=max_graph_edges,
    )
    deduplication = build_search_hit_deduplication(normalized_matches, trusted_diff=(trusted_diffs or {}).get(60))
    workbook = build_hypothesis_workbook(
        normalized_matches,
        keywords=keywords,
        clusters=clusters["clusters"],
        entities=entities["entities"],
        timeline_events=timeline["events"],
    )
    review_workflow_manifest = build_analysis_review_workflow_manifest(
        matches=normalized_matches,
        clusters=clusters,
        entities=entities,
        graph=graph,
        timeline=timeline,
        workbook=workbook,
        deduplication=deduplication,
    )
    core_accuracy_gates = analysis_core_accuracy_gates(
        matches=normalized_matches,
        clusters=clusters,
        entities=entities,
        graph=graph,
        timeline=timeline,
        workbook=workbook,
        deduplication=deduplication,
        review_workflow_manifest=review_workflow_manifest,
        trusted_diffs=trusted_diffs or {},
    )
    report_grade = analysis_report_grade_assessment()
    return {
        "summary": {
            "match_count": len(normalized_matches),
            "cluster_count": len(clusters["clusters"]),
            "entity_count": len(entities["entities"]),
            "graph_node_count": graph["summary"]["node_count"],
            "graph_edge_count": graph["summary"]["edge_count"],
            "timeline_event_count": len(timeline["events"]),
            "workbook_hypothesis_count": len(workbook["hypotheses"]),
            "duplicate_group_count": deduplication["summary"]["duplicate_group_count"],
            "duplicate_match_count": deduplication["summary"]["duplicate_match_count"],
            "review_assignment_queue_count": review_workflow_manifest["summary"]["assignment_queue_count"],
            "compare_candidate_set_count": review_workflow_manifest["summary"]["compare_candidate_set_count"],
            "commercial_gap_ids": ANALYSIS_GAP_IDS,
            "commercial_grade_ready": False,
        },
        "clusters": clusters,
        "entities": entities,
        "graph": graph,
        "timeline": timeline,
        "deduplication": deduplication,
        "workbook": workbook,
        "analysis_review_workflow_manifest": review_workflow_manifest,
        "analysis_review_workflow_manifest_hash": review_workflow_manifest["manifest_sha256"],
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": analysis_commercial_uplift_evidence(
            matches=normalized_matches,
            clusters=clusters,
            entities=entities,
            graph=graph,
            timeline=timeline,
            workbook=workbook,
            review_workflow_manifest=review_workflow_manifest,
            core_accuracy_gates=core_accuracy_gates,
            report_grade=report_grade,
            max_clusters=max_clusters,
            max_entities=max_entities,
            max_graph_edges=max_graph_edges,
            max_timeline_events=max_timeline_events,
            trusted_diffs=trusted_diffs or {},
        ),
        "analysis_native_capabilities": dict(ANALYSIS_NATIVE_CAPABILITIES),
        "analysis_report_grade_assessment": report_grade,
        "analysis_analyst_review_profile": analysis_analyst_review_profile(
            matches=normalized_matches,
            clusters=clusters,
            entities=entities,
            graph=graph,
            timeline=timeline,
            workbook=workbook,
            deduplication=deduplication,
            review_workflow_manifest=review_workflow_manifest,
            report_grade=report_grade,
        ),
        "limitations": [
            "Analysis pivots are derived from bounded search results, not a full re-index.",
            "Entities and clusters are triage aids; verify source rows and hashes before reporting.",
            "Graph output is capped to keep web and CLI review responsive on large cases.",
        ],
    }
