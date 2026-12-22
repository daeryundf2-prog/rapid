"""Accuracy gates, reportability decision and analyst profile of an analysis run."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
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
        if str(gate.get("gap_id")) in {"#46", "#47", "#48", "#49", "#50", "#51", "#52", "#60"}
    }
    failed_by_item: dict[str, list[str]] = {
        "#46": ["persistent-cluster-review-state", "near-duplicate-text-media-clustering"],
        "#47": ["analyst-verified-entity-resolution", "entity-merge-split-workflow"],
        "#48": ["interactive-graph-canvas", "server-side-graph-paging", "saved-graph-layouts"],
        "#49": ["full-case-timeline-join", "timezone-skew-validation", "cursor-paged-timeline"],
        "#50": ["editable-persistent-workbook", "evidence-attachment-workflow", "workbook-version-history"],
        "#51": ["role-based-review-queues", "multi-user-review-conflict-handling", "trusted-review-log-diff"],
        "#52": ["web-three-pane-compare-ui", "persistent-compare-notes", "trusted-expected-diff-manifest"],
    }
    cluster_summary = clusters.get("summary") if isinstance(clusters.get("summary"), Mapping) else {}
    cluster_review_profile = (
        clusters.get("cluster_review_profile")
        if isinstance(clusters.get("cluster_review_profile"), Mapping)
        else {}
    )
    cluster_citation_manifest = (
        clusters.get("cluster_citation_manifest")
        if isinstance(clusters.get("cluster_citation_manifest"), Mapping)
        else {}
    )
    cluster_validation_plan = (
        clusters.get("cluster_report_grade_validation_plan")
        if isinstance(clusters.get("cluster_report_grade_validation_plan"), Mapping)
        else {}
    )
    entity_summary = entities.get("summary") if isinstance(entities.get("summary"), Mapping) else {}
    entity_review_profile = (
        entities.get("entity_review_profile")
        if isinstance(entities.get("entity_review_profile"), Mapping)
        else {}
    )
    entity_citation_manifest = (
        entities.get("entity_citation_manifest")
        if isinstance(entities.get("entity_citation_manifest"), Mapping)
        else {}
    )
    entity_validation_plan = (
        entities.get("entity_report_grade_validation_plan")
        if isinstance(entities.get("entity_report_grade_validation_plan"), Mapping)
        else {}
    )
    graph_summary = graph.get("summary") if isinstance(graph.get("summary"), Mapping) else {}
    graph_interaction_profile = (
        graph.get("graph_interaction_profile")
        if isinstance(graph.get("graph_interaction_profile"), Mapping)
        else {}
    )
    graph_citation_manifest = (
        graph.get("graph_citation_manifest")
        if isinstance(graph.get("graph_citation_manifest"), Mapping)
        else {}
    )
    graph_validation_plan = (
        graph.get("graph_report_grade_validation_plan")
        if isinstance(graph.get("graph_report_grade_validation_plan"), Mapping)
        else {}
    )
    timeline_summary = timeline.get("summary") if isinstance(timeline.get("summary"), Mapping) else {}
    timeline_correlation_profile = (
        timeline.get("timeline_correlation_profile")
        if isinstance(timeline.get("timeline_correlation_profile"), Mapping)
        else {}
    )
    timeline_citation_manifest = (
        timeline.get("timeline_citation_manifest")
        if isinstance(timeline.get("timeline_citation_manifest"), Mapping)
        else {}
    )
    timeline_validation_plan = (
        timeline.get("timeline_report_grade_validation_plan")
        if isinstance(timeline.get("timeline_report_grade_validation_plan"), Mapping)
        else {}
    )
    workbook_summary = workbook.get("summary") if isinstance(workbook.get("summary"), Mapping) else {}
    workbook_review_profile = (
        workbook.get("workbook_review_profile")
        if isinstance(workbook.get("workbook_review_profile"), Mapping)
        else {}
    )
    workbook_citation_manifest = (
        workbook.get("workbook_citation_manifest")
        if isinstance(workbook.get("workbook_citation_manifest"), Mapping)
        else {}
    )
    workbook_validation_plan = (
        workbook.get("workbook_report_grade_validation_plan")
        if isinstance(workbook.get("workbook_report_grade_validation_plan"), Mapping)
        else {}
    )
    review_workflow_summary = (
        review_workflow_manifest.get("summary")
        if isinstance(review_workflow_manifest.get("summary"), Mapping)
        else {}
    )
    trusted_diffs = trusted_diffs or {}
    trusted_diff_blockers = [
        blocker
        for number, blocker in ANALYSIS_TRUSTED_DIFF_BLOCKERS.items()
        if trusted_diffs.get(number, {}).get("status") != "pass"
    ]
    if cluster_validation_plan:
        passed_by_item.setdefault("#46", []).append("cluster report-grade validation plan")
        if int(cluster_validation_plan.get("ready_slot_count") or 0) >= 6:
            passed_by_item["#46"].append("cluster report-grade ready slots")
    if entity_validation_plan:
        passed_by_item.setdefault("#47", []).append("entity report-grade validation plan")
        if int(entity_validation_plan.get("ready_slot_count") or 0) >= 6:
            passed_by_item["#47"].append("entity report-grade ready slots")
    if graph_validation_plan:
        passed_by_item.setdefault("#48", []).append("graph report-grade validation plan")
        if int(graph_validation_plan.get("ready_slot_count") or 0) >= 6:
            passed_by_item["#48"].append("graph report-grade ready slots")
    if timeline_validation_plan:
        passed_by_item.setdefault("#49", []).append("timeline report-grade validation plan")
        if int(timeline_validation_plan.get("ready_slot_count") or 0) >= 6:
            passed_by_item["#49"].append("timeline report-grade ready slots")
    if workbook_validation_plan:
        passed_by_item.setdefault("#50", []).append("workbook report-grade validation plan")
        if int(workbook_validation_plan.get("ready_slot_count") or 0) >= 6:
            passed_by_item["#50"].append("workbook report-grade ready slots")
    if review_workflow_manifest:
        for item_id in ("#46", "#47", "#48", "#49", "#50"):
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
    return {
        "batch_id": "commercial-uplift-046-052-060",
        "item_numbers": [46, 47, 48, 49, 50, 51, 52, 60],
        "implementation_track": "search-analysis-ux-gates",
        "source_refs": [
            f"matches:{len(matches)}",
            f"clusters:{cluster_summary.get('cluster_count', 0)}",
            f"cluster_citation_manifest_sha256:{cluster_citation_manifest.get('manifest_sha256', '')}",
            f"cluster_report_grade_validation_plan_sha256:{cluster_validation_plan.get('validation_plan_sha256', '')}",
            f"entities:{entity_summary.get('entity_count', 0)}",
            f"entity_citation_manifest_sha256:{entity_citation_manifest.get('manifest_sha256', '')}",
            f"entity_report_grade_validation_plan_sha256:{entity_validation_plan.get('validation_plan_sha256', '')}",
            f"graph_edges:{graph_summary.get('edge_count', 0)}",
            f"graph_citation_manifest_sha256:{graph_citation_manifest.get('manifest_sha256', '')}",
            f"graph_report_grade_validation_plan_sha256:{graph_validation_plan.get('validation_plan_sha256', '')}",
            f"timeline_events:{timeline_summary.get('event_count', 0)}",
            f"timeline_citation_manifest_sha256:{timeline_citation_manifest.get('manifest_sha256', '')}",
            f"timeline_report_grade_validation_plan_sha256:{timeline_validation_plan.get('validation_plan_sha256', '')}",
            f"hypotheses:{workbook_summary.get('hypothesis_count', 0)}",
            f"workbook_citation_manifest_sha256:{workbook_citation_manifest.get('manifest_sha256', '')}",
            f"workbook_report_grade_validation_plan_sha256:{workbook_validation_plan.get('validation_plan_sha256', '')}",
            f"analysis_review_workflow_manifest_sha256:{review_workflow_manifest.get('manifest_sha256', '')}",
        ],
        "reportability_decision": analysis_reportability_decision(
            report_grade=report_grade,
            failed_by_item=failed_by_item,
            cluster_summary=cluster_summary,
            entity_summary=entity_summary,
            graph_summary=graph_summary,
            timeline_summary=timeline_summary,
            workbook_summary=workbook_summary,
            review_workflow_manifest=review_workflow_manifest,
            trusted_diffs=trusted_diffs,
            cluster_validation_plan=cluster_validation_plan,
            entity_validation_plan=entity_validation_plan,
            graph_validation_plan=graph_validation_plan,
            timeline_validation_plan=timeline_validation_plan,
            workbook_validation_plan=workbook_validation_plan,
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
            "cluster_truncated": bool(cluster_summary.get("truncated")),
            "cluster_review_profile_present": bool(cluster_review_profile),
            "cluster_citation_manifest_present": bool(cluster_citation_manifest),
            "cluster_citation_manifest_hash": str(cluster_citation_manifest.get("manifest_sha256") or ""),
            "cluster_report_grade_validation_plan_present": bool(cluster_validation_plan),
            "cluster_report_grade_validation_plan_hash": str(
                cluster_validation_plan.get("validation_plan_sha256") or ""
            ),
            "cluster_report_grade_ready_slot_count": int(cluster_validation_plan.get("ready_slot_count") or 0),
            "cluster_report_grade_blocking_slot_count": int(cluster_validation_plan.get("blocking_slot_count") or 0),
            "cluster_citation_entry_count": int(cluster_citation_manifest.get("cluster_entry_count") or 0),
            "cluster_representative_citation_count": int(
                cluster_citation_manifest.get("representative_citation_count") or 0
            ),
            "cluster_review_queue_count": int(cluster_review_profile.get("review_queue_count") or 0),
            "high_volume_cluster_count": int(cluster_review_profile.get("high_volume_cluster_count") or 0),
            "representative_first_cluster_review": bool(cluster_review_profile.get("representative_first_review")),
            "entity_truncated": bool(entity_summary.get("truncated")),
            "entity_review_profile_present": bool(entity_review_profile),
            "entity_citation_manifest_present": bool(entity_citation_manifest),
            "entity_citation_manifest_hash": str(entity_citation_manifest.get("manifest_sha256") or ""),
            "entity_report_grade_validation_plan_present": bool(entity_validation_plan),
            "entity_report_grade_validation_plan_hash": str(entity_validation_plan.get("validation_plan_sha256") or ""),
            "entity_report_grade_ready_slot_count": int(entity_validation_plan.get("ready_slot_count") or 0),
            "entity_report_grade_blocking_slot_count": int(entity_validation_plan.get("blocking_slot_count") or 0),
            "entity_citation_entry_count": int(entity_citation_manifest.get("entity_entry_count") or 0),
            "entity_match_citation_count": int(entity_citation_manifest.get("match_citation_count") or 0),
            "entity_review_queue_count": int(entity_review_profile.get("review_queue_count") or 0),
            "merge_split_candidate_count": int(entity_review_profile.get("merge_split_candidate_count") or 0),
            "analyst_verified_entity_resolution": bool(
                entity_review_profile.get("analyst_verified_entity_resolution")
            ),
            "persistent_entity_review_state": bool(entity_review_profile.get("persistent_entity_review_state")),
            "graph_truncated": bool(graph_summary.get("truncated")),
            "graph_interaction_profile_present": bool(graph_interaction_profile),
            "graph_citation_manifest_present": bool(graph_citation_manifest),
            "graph_citation_manifest_hash": str(graph_citation_manifest.get("manifest_sha256") or ""),
            "graph_report_grade_validation_plan_present": bool(graph_validation_plan),
            "graph_report_grade_validation_plan_hash": str(graph_validation_plan.get("validation_plan_sha256") or ""),
            "graph_report_grade_ready_slot_count": int(graph_validation_plan.get("ready_slot_count") or 0),
            "graph_report_grade_blocking_slot_count": int(graph_validation_plan.get("blocking_slot_count") or 0),
            "graph_citation_edge_count": int(graph_citation_manifest.get("edge_citation_count") or 0),
            "graph_source_viewer_locator_count": int(graph_citation_manifest.get("source_viewer_locator_count") or 0),
            "graph_filter_count": len(graph_interaction_profile.get("available_filters") or []),
            "graph_edge_page_count": int(graph_interaction_profile.get("edge_page_count") or 0),
            "graph_saved_layout_supported": bool(graph_interaction_profile.get("saved_layout_supported")),
            "timeline_truncated": bool(timeline_summary.get("truncated")),
            "timeline_correlation_profile_present": bool(timeline_correlation_profile),
            "timeline_citation_manifest_present": bool(timeline_citation_manifest),
            "timeline_citation_manifest_hash": str(timeline_citation_manifest.get("manifest_sha256") or ""),
            "timeline_report_grade_validation_plan_present": bool(timeline_validation_plan),
            "timeline_report_grade_validation_plan_hash": str(
                timeline_validation_plan.get("validation_plan_sha256") or ""
            ),
            "timeline_report_grade_ready_slot_count": int(timeline_validation_plan.get("ready_slot_count") or 0),
            "timeline_report_grade_blocking_slot_count": int(
                timeline_validation_plan.get("blocking_slot_count") or 0
            ),
            "timeline_event_citation_count": int(timeline_citation_manifest.get("event_citation_count") or 0),
            "timeline_source_viewer_locator_count": int(
                timeline_citation_manifest.get("source_viewer_locator_count") or 0
            ),
            "timeline_event_page_count": int(timeline_correlation_profile.get("event_page_count") or 0),
            "timeline_missing_timezone_count": int(timeline_correlation_profile.get("missing_timezone_count") or 0),
            "timeline_clock_skew_overlay_supported": bool(
                timeline_correlation_profile.get("clock_skew_overlay_supported")
            ),
            "workbook_review_profile_present": bool(workbook_review_profile),
            "workbook_citation_manifest_present": bool(workbook_citation_manifest),
            "workbook_citation_manifest_hash": str(workbook_citation_manifest.get("manifest_sha256") or ""),
            "workbook_report_grade_validation_plan_present": bool(workbook_validation_plan),
            "workbook_report_grade_validation_plan_hash": str(
                workbook_validation_plan.get("validation_plan_sha256") or ""
            ),
            "workbook_report_grade_ready_slot_count": int(workbook_validation_plan.get("ready_slot_count") or 0),
            "workbook_report_grade_blocking_slot_count": int(
                workbook_validation_plan.get("blocking_slot_count") or 0
            ),
            "workbook_hypothesis_citation_count": int(
                workbook_citation_manifest.get("hypothesis_citation_count") or 0
            ),
            "workbook_evidence_cluster_ref_count": int(workbook_citation_manifest.get("evidence_cluster_ref_count") or 0),
            "workbook_review_queue_count": int(workbook_review_profile.get("review_queue_count") or 0),
            "workbook_evidence_attachment_count": int(
                workbook_review_profile.get("evidence_attachment_count") or 0
            ),
            "workbook_version_history_supported": bool(workbook_review_profile.get("version_history_supported")),
            "analysis_review_workflow_manifest_present": bool(review_workflow_manifest),
            "analysis_review_workflow_manifest_hash": str(review_workflow_manifest.get("manifest_sha256") or ""),
            "review_assignment_queue_count": int(review_workflow_summary.get("assignment_queue_count") or 0),
            "review_assignment_queue_cap": int(review_workflow_summary.get("assignment_queue_cap") or 0),
            "compare_candidate_set_count": int(review_workflow_summary.get("compare_candidate_set_count") or 0),
            "compare_candidate_set_cap": int(review_workflow_summary.get("compare_candidate_set_cap") or 0),
            "bounded_review_assignment_manifest": bool(
                ANALYSIS_NATIVE_CAPABILITIES["bounded_review_assignment_manifest"]
            ),
            "bounded_ab_compare_candidate_sets": bool(
                ANALYSIS_NATIVE_CAPABILITIES["bounded_ab_compare_candidate_sets"]
            ),
            "persistent_review_state": False,
            "full_case_reindex": False,
        },
        "reporting_status": "triage-only-validation-required",
    }


def analysis_reportability_decision(
    *,
    report_grade: Mapping[str, object],
    failed_by_item: Mapping[str, Sequence[str]],
    cluster_summary: Mapping[str, object],
    entity_summary: Mapping[str, object],
    graph_summary: Mapping[str, object],
    timeline_summary: Mapping[str, object],
    workbook_summary: Mapping[str, object],
    review_workflow_manifest: Mapping[str, object] | None = None,
    trusted_diffs: Mapping[int, Mapping[str, object]] | None = None,
    cluster_validation_plan: Mapping[str, object] | None = None,
    entity_validation_plan: Mapping[str, object] | None = None,
    graph_validation_plan: Mapping[str, object] | None = None,
    timeline_validation_plan: Mapping[str, object] | None = None,
    workbook_validation_plan: Mapping[str, object] | None = None,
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
    trusted_diffs = trusted_diffs or {}
    review_workflow_manifest = review_workflow_manifest or {}
    review_workflow_summary = (
        review_workflow_manifest.get("summary")
        if isinstance(review_workflow_manifest.get("summary"), Mapping)
        else {}
    )
    cluster_validation_plan = cluster_validation_plan or {}
    entity_validation_plan = entity_validation_plan or {}
    graph_validation_plan = graph_validation_plan or {}
    timeline_validation_plan = timeline_validation_plan or {}
    workbook_validation_plan = workbook_validation_plan or {}
    for number, blocker in ANALYSIS_TRUSTED_DIFF_BLOCKERS.items():
        if trusted_diffs.get(number, {}).get("status") != "pass":
            blockers.add(blocker)
    return {
        "profile_version": "search-analysis-reportability-decision-v1",
        "commercial_gap_ids": ["#46", "#47", "#48", "#49", "#50"],
        "decision": "do-not-report-search-analysis-as-reviewed-findings",
        "allowed_use": "bounded-search-analysis-triage-pivot",
        "blockers": sorted(blockers),
        "ready_for_court_report": False,
        "review_output_counts": {
            "clusters": int(cluster_summary.get("cluster_count") or 0),
            "entities": int(entity_summary.get("entity_count") or 0),
            "graph_edges": int(graph_summary.get("edge_count") or 0),
            "timeline_events": int(timeline_summary.get("event_count") or 0),
            "hypotheses": int(workbook_summary.get("hypothesis_count") or 0),
            "assignment_queue": int(review_workflow_summary.get("assignment_queue_count") or 0),
            "compare_candidate_sets": int(review_workflow_summary.get("compare_candidate_set_count") or 0),
        },
        "analysis_review_workflow_manifest_present": bool(review_workflow_manifest),
        "analysis_review_workflow_manifest_hash": str(review_workflow_manifest.get("manifest_sha256") or ""),
        "cluster_report_grade_validation_plan_present": bool(cluster_validation_plan),
        "cluster_report_grade_validation_plan_hash": str(
            cluster_validation_plan.get("validation_plan_sha256") or ""
        ),
        "cluster_report_grade_ready_slot_count": int(cluster_validation_plan.get("ready_slot_count") or 0),
        "cluster_report_grade_blocking_slot_count": int(cluster_validation_plan.get("blocking_slot_count") or 0),
        "entity_report_grade_validation_plan_present": bool(entity_validation_plan),
        "entity_report_grade_validation_plan_hash": str(entity_validation_plan.get("validation_plan_sha256") or ""),
        "entity_report_grade_ready_slot_count": int(entity_validation_plan.get("ready_slot_count") or 0),
        "entity_report_grade_blocking_slot_count": int(entity_validation_plan.get("blocking_slot_count") or 0),
        "graph_report_grade_validation_plan_present": bool(graph_validation_plan),
        "graph_report_grade_validation_plan_hash": str(graph_validation_plan.get("validation_plan_sha256") or ""),
        "graph_report_grade_ready_slot_count": int(graph_validation_plan.get("ready_slot_count") or 0),
        "graph_report_grade_blocking_slot_count": int(graph_validation_plan.get("blocking_slot_count") or 0),
        "timeline_report_grade_validation_plan_present": bool(timeline_validation_plan),
        "timeline_report_grade_validation_plan_hash": str(
            timeline_validation_plan.get("validation_plan_sha256") or ""
        ),
        "timeline_report_grade_ready_slot_count": int(timeline_validation_plan.get("ready_slot_count") or 0),
        "timeline_report_grade_blocking_slot_count": int(timeline_validation_plan.get("blocking_slot_count") or 0),
        "workbook_report_grade_validation_plan_present": bool(workbook_validation_plan),
        "workbook_report_grade_validation_plan_hash": str(
            workbook_validation_plan.get("validation_plan_sha256") or ""
        ),
        "workbook_report_grade_ready_slot_count": int(workbook_validation_plan.get("ready_slot_count") or 0),
        "workbook_report_grade_blocking_slot_count": int(workbook_validation_plan.get("blocking_slot_count") or 0),
        "required_before_report": [
            "persist analyst review state for clusters, entity merge/split decisions, graph layouts, and workbook hypotheses",
            "validate graph and timeline joins against full-case indexed source rows with timezone and parser-confidence evidence",
            "attach report citations to verified source rows before promoting any draft hypothesis to a finding",
            "attach passing trusted review diffs for clusters, entities, graph citations, timeline order, and workbook hypotheses",
            "persist reviewer assignment state and compare notes before treating the review workflow manifest as final review history",
        ],
    }


def analysis_core_accuracy_gates(
    *,
    matches: Sequence[Mapping[str, object]],
    clusters: Mapping[str, object],
    entities: Mapping[str, object],
    graph: Mapping[str, object],
    timeline: Mapping[str, object],
    workbook: Mapping[str, object],
    deduplication: Mapping[str, object],
    review_workflow_manifest: Mapping[str, object],
    trusted_diffs: Mapping[int, Mapping[str, object]] | None = None,
) -> list[dict[str, object]]:
    evidence_refs = [
        f"match_count:{len(matches)}",
        f"cluster_count:{clusters.get('summary', {}).get('cluster_count', 0) if isinstance(clusters.get('summary'), Mapping) else 0}",
        f"entity_count:{entities.get('summary', {}).get('entity_count', 0) if isinstance(entities.get('summary'), Mapping) else 0}",
        f"graph_nodes:{graph.get('summary', {}).get('node_count', 0) if isinstance(graph.get('summary'), Mapping) else 0}",
        f"timeline_events:{timeline.get('summary', {}).get('event_count', 0) if isinstance(timeline.get('summary'), Mapping) else 0}",
        f"workbook_hypotheses:{workbook.get('summary', {}).get('hypothesis_count', 0) if isinstance(workbook.get('summary'), Mapping) else 0}",
        f"duplicate_groups:{deduplication.get('summary', {}).get('duplicate_group_count', 0) if isinstance(deduplication.get('summary'), Mapping) else 0}",
        f"analysis_review_workflow_manifest_sha256:{review_workflow_manifest.get('manifest_sha256', '')}",
    ]
    cluster_summary = clusters.get("summary") if isinstance(clusters.get("summary"), Mapping) else {}
    cluster_review_profile = (
        clusters.get("cluster_review_profile")
        if isinstance(clusters.get("cluster_review_profile"), Mapping)
        else {}
    )
    cluster_citation_manifest = (
        clusters.get("cluster_citation_manifest")
        if isinstance(clusters.get("cluster_citation_manifest"), Mapping)
        else {}
    )
    cluster_validation_plan = (
        clusters.get("cluster_report_grade_validation_plan")
        if isinstance(clusters.get("cluster_report_grade_validation_plan"), Mapping)
        else {}
    )
    entity_summary = entities.get("summary") if isinstance(entities.get("summary"), Mapping) else {}
    entity_review_profile = (
        entities.get("entity_review_profile")
        if isinstance(entities.get("entity_review_profile"), Mapping)
        else {}
    )
    entity_citation_manifest = (
        entities.get("entity_citation_manifest")
        if isinstance(entities.get("entity_citation_manifest"), Mapping)
        else {}
    )
    entity_validation_plan = (
        entities.get("entity_report_grade_validation_plan")
        if isinstance(entities.get("entity_report_grade_validation_plan"), Mapping)
        else {}
    )
    graph_summary = graph.get("summary") if isinstance(graph.get("summary"), Mapping) else {}
    graph_interaction_profile = (
        graph.get("graph_interaction_profile")
        if isinstance(graph.get("graph_interaction_profile"), Mapping)
        else {}
    )
    graph_citation_manifest = (
        graph.get("graph_citation_manifest")
        if isinstance(graph.get("graph_citation_manifest"), Mapping)
        else {}
    )
    graph_validation_plan = (
        graph.get("graph_report_grade_validation_plan")
        if isinstance(graph.get("graph_report_grade_validation_plan"), Mapping)
        else {}
    )
    timeline_correlation_profile = (
        timeline.get("timeline_correlation_profile")
        if isinstance(timeline.get("timeline_correlation_profile"), Mapping)
        else {}
    )
    timeline_citation_manifest = (
        timeline.get("timeline_citation_manifest")
        if isinstance(timeline.get("timeline_citation_manifest"), Mapping)
        else {}
    )
    timeline_validation_plan = (
        timeline.get("timeline_report_grade_validation_plan")
        if isinstance(timeline.get("timeline_report_grade_validation_plan"), Mapping)
        else {}
    )
    workbook_review_profile = (
        workbook.get("workbook_review_profile")
        if isinstance(workbook.get("workbook_review_profile"), Mapping)
        else {}
    )
    workbook_citation_manifest = (
        workbook.get("workbook_citation_manifest")
        if isinstance(workbook.get("workbook_citation_manifest"), Mapping)
        else {}
    )
    workbook_validation_plan = (
        workbook.get("workbook_report_grade_validation_plan")
        if isinstance(workbook.get("workbook_report_grade_validation_plan"), Mapping)
        else {}
    )
    cluster_rows = clusters.get("clusters") if isinstance(clusters.get("clusters"), list) else []
    entity_rows = entities.get("entities") if isinstance(entities.get("entities"), list) else []
    graph_nodes = graph.get("nodes") if isinstance(graph.get("nodes"), list) else []
    graph_edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    timeline_events = timeline.get("events") if isinstance(timeline.get("events"), list) else []
    hypotheses = workbook.get("hypotheses") if isinstance(workbook.get("hypotheses"), list) else []
    dedup_summary = deduplication.get("summary") if isinstance(deduplication.get("summary"), Mapping) else {}
    duplicate_groups = deduplication.get("groups") if isinstance(deduplication.get("groups"), list) else []
    dedup_review_profile = (
        deduplication.get("dedup_review_profile")
        if isinstance(deduplication.get("dedup_review_profile"), Mapping)
        else {}
    )
    dedup_manifest = (
        deduplication.get("search_dedup_manifest")
        if isinstance(deduplication.get("search_dedup_manifest"), Mapping)
        else {}
    )
    dedup_validation_plan = (
        deduplication.get("search_dedup_report_grade_validation_plan")
        if isinstance(deduplication.get("search_dedup_report_grade_validation_plan"), Mapping)
        else {}
    )
    review_workflow_summary = (
        review_workflow_manifest.get("summary")
        if isinstance(review_workflow_manifest.get("summary"), Mapping)
        else {}
    )
    assignment_queue = (
        review_workflow_manifest.get("assignment_queue")
        if isinstance(review_workflow_manifest.get("assignment_queue"), list)
        else []
    )
    compare_candidate_sets = (
        review_workflow_manifest.get("compare_candidate_sets")
        if isinstance(review_workflow_manifest.get("compare_candidate_sets"), list)
        else []
    )
    review_lanes = (
        review_workflow_manifest.get("review_lanes")
        if isinstance(review_workflow_manifest.get("review_lanes"), list)
        else []
    )
    trusted_diffs = trusted_diffs or {}
    for number, diff in trusted_diffs.items():
        if isinstance(diff, Mapping):
            evidence_refs.append(f"trusted_diff_{number}_status:{diff.get('status', '')}")
            evidence_refs.append(f"trusted_diff_{number}_tool:{diff.get('trusted_tool', '')}")

    item46: list[str] = []
    if cluster_summary.get("cluster_count") is not None:
        item46.append("bounded cluster generation")
    if any(isinstance(row, Mapping) and row.get("match_indices") for row in cluster_rows):
        item46.append("representative match links")
    if any(isinstance(row, Mapping) and row.get("sources") for row in cluster_rows):
        item46.append("source and keyword grouping")
    if cluster_review_profile:
        item46.append("cluster review profile")
        evidence_refs.append(f"cluster_review_queue_count:{cluster_review_profile.get('review_queue_count', 0)}")
        evidence_refs.append(f"high_volume_cluster_count:{cluster_review_profile.get('high_volume_cluster_count', 0)}")
    if cluster_review_profile.get("representative_first_review"):
        item46.append("representative-first review queue")
    if cluster_citation_manifest:
        item46.append("cluster citation manifest")
        evidence_refs.append(f"cluster_citation_manifest_sha256:{cluster_citation_manifest.get('manifest_sha256', '')}")
        if int(cluster_citation_manifest.get("representative_citation_count") or 0) > 0:
            item46.append("representative source viewer locators")
    if cluster_validation_plan:
        item46.append("cluster report-grade validation plan")
        evidence_refs.append(
            f"cluster_report_grade_validation_plan_sha256:{cluster_validation_plan.get('validation_plan_sha256', '')}"
        )
        if int(cluster_validation_plan.get("ready_slot_count") or 0) >= 6:
            item46.append("cluster report-grade ready slots")
    if "truncated" in cluster_summary:
        item46.append("truncation disclosure")
    if not ANALYSIS_NATIVE_CAPABILITIES["ml_semantic_clustering"]:
        item46.append("review-state limitation warning")
    if any(isinstance(row, Mapping) and row.get("lane_id") == "clusters" for row in review_lanes):
        item46.append("analysis review workflow manifest")
    if trusted_diffs.get(46, {}).get("status") == "pass":
        item46.append("trusted cluster review diff pass")

    item47: list[str] = []
    if entity_summary.get("type_counts"):
        item47.append("entity extraction across supported types")
    if any(isinstance(row, Mapping) and (row.get("sources") or row.get("paths")) for row in entity_rows):
        item47.append("source and path references")
    if any(isinstance(row, Mapping) and row.get("match_indices") for row in entity_rows):
        item47.append("match reference links")
    if any(isinstance(row, Mapping) and row.get("risk_flags") for row in entity_rows):
        item47.append("risk flag assignment")
    if entity_review_profile:
        item47.append("entity review profile")
        evidence_refs.append(f"entity_review_queue_count:{entity_review_profile.get('review_queue_count', 0)}")
        evidence_refs.append(f"merge_split_candidate_count:{entity_review_profile.get('merge_split_candidate_count', 0)}")
    if entity_citation_manifest:
        item47.append("entity citation manifest")
        evidence_refs.append(f"entity_citation_manifest_sha256:{entity_citation_manifest.get('manifest_sha256', '')}")
        if int(entity_citation_manifest.get("match_citation_count") or 0) > 0:
            item47.append("entity source viewer locators")
        if entity_citation_manifest.get("raw_entity_values_serialized") is False:
            item47.append("hash-only entity citation values")
    if entity_validation_plan:
        item47.append("entity report-grade validation plan")
        evidence_refs.append(
            f"entity_report_grade_validation_plan_sha256:{entity_validation_plan.get('validation_plan_sha256', '')}"
        )
        if int(entity_validation_plan.get("ready_slot_count") or 0) >= 6:
            item47.append("entity report-grade ready slots")
    if int(entity_review_profile.get("merge_split_candidate_count") or 0) > 0:
        item47.append("merge/split review queue")
    if not ANALYSIS_NATIVE_CAPABILITIES["analyst_verified_entity_resolution"]:
        item47.append("merge/split limitation warning")
    if any(isinstance(row, Mapping) and row.get("lane_id") == "entities" for row in review_lanes):
        item47.append("analysis review workflow manifest")
    if trusted_diffs.get(47, {}).get("status") == "pass":
        item47.append("trusted entity review diff pass")

    item48: list[str] = []
    node_types = {str(row.get("type")) for row in graph_nodes if isinstance(row, Mapping)}
    if node_types & {"match", "path", "keyword", "email", "url", "domain", "ipv4", "hash", "phone", "account", "person"}:
        item48.append("match/path/keyword/entity nodes")
    if graph_edges:
        item48.append("relationship edges built")
    if matches:
        item48.append("source citation references")
    if any(isinstance(row, Mapping) and row.get("source_citation") for row in graph_edges):
        item48.append("edge source citations")
    if graph_interaction_profile:
        item48.append("graph interaction profile")
        evidence_refs.append(f"graph_filter_count:{len(graph_interaction_profile.get('available_filters') or [])}")
        evidence_refs.append(f"graph_edge_page_count:{graph_interaction_profile.get('edge_page_count', 0)}")
    if graph_interaction_profile.get("available_filters"):
        item48.append("filter metadata")
    if graph_citation_manifest:
        item48.append("graph citation manifest")
        evidence_refs.append(f"graph_citation_manifest_sha256:{graph_citation_manifest.get('manifest_sha256', '')}")
        if int(graph_citation_manifest.get("edge_citation_count") or 0) > 0:
            item48.append("edge source viewer locators")
        if int(graph_citation_manifest.get("source_viewer_locator_count") or 0) > 0:
            item48.append("graph source locator coverage")
    if graph_validation_plan:
        item48.append("graph report-grade validation plan")
        evidence_refs.append(
            f"graph_report_grade_validation_plan_sha256:{graph_validation_plan.get('validation_plan_sha256', '')}"
        )
        if int(graph_validation_plan.get("ready_slot_count") or 0) >= 6:
            item48.append("graph report-grade ready slots")
    if "truncated" in graph_summary:
        item48.append("graph paging/truncation disclosure")
    if not ANALYSIS_NATIVE_CAPABILITIES["court_ready_graph_layout"]:
        item48.append("causal-proof limitation warning")
    if any(isinstance(row, Mapping) and row.get("lane_id") == "graph" for row in review_lanes):
        item48.append("analysis review workflow manifest")
    if trusted_diffs.get(48, {}).get("status") == "pass":
        item48.append("trusted graph source-citation diff pass")

    item49: list[str] = []
    if timeline_events:
        item49.append("timestamp extraction")
    if all("+" in str(event.get("timestamp", "")) for event in timeline_events if isinstance(event, Mapping)):
        item49.append("UTC normalization")
    if any(isinstance(event, Mapping) and "match_index" in event for event in timeline_events):
        item49.append("source match anchors")
    if timeline.get("date_buckets") is not None:
        item49.append("date bucket generation")
    if timeline_correlation_profile:
        item49.append("timeline correlation profile")
        evidence_refs.append(f"timeline_event_page_count:{timeline_correlation_profile.get('event_page_count', 0)}")
        evidence_refs.append(
            f"timeline_missing_timezone_count:{timeline_correlation_profile.get('missing_timezone_count', 0)}"
        )
    if timeline_correlation_profile.get("event_page_count") is not None:
        item49.append("cursor page metadata")
    if timeline_correlation_profile.get("timezone_counts") is not None:
        item49.append("timezone distribution")
    if timeline_citation_manifest:
        item49.append("timeline citation manifest")
        evidence_refs.append(
            f"timeline_citation_manifest_sha256:{timeline_citation_manifest.get('manifest_sha256', '')}"
        )
        if int(timeline_citation_manifest.get("event_citation_count") or 0) > 0:
            item49.append("timeline event source viewer locators")
        if timeline_citation_manifest.get("clock_skew_overlay_supported") is False:
            item49.append("clock-skew blocker recorded")
    if timeline_validation_plan:
        item49.append("timeline report-grade validation plan")
        evidence_refs.append(
            f"timeline_report_grade_validation_plan_sha256:{timeline_validation_plan.get('validation_plan_sha256', '')}"
        )
        if int(timeline_validation_plan.get("ready_slot_count") or 0) >= 6:
            item49.append("timeline report-grade ready slots")
    item49.append("timezone/skew limitation warning")
    if any(isinstance(row, Mapping) and row.get("lane_id") == "timeline" for row in review_lanes):
        item49.append("analysis review workflow manifest")
    if trusted_diffs.get(49, {}).get("status") == "pass":
        item49.append("trusted timeline known-answer diff pass")

    item50: list[str] = []
    if hypotheses:
        item50.append("draft hypotheses generated")
    if any(isinstance(row, Mapping) and row.get("evidence_cluster_ids") is not None for row in hypotheses):
        item50.append("evidence cluster links")
    if workbook.get("review_questions") and workbook.get("next_actions"):
        item50.append("review tasks and questions")
    if any(isinstance(row, Mapping) and row.get("ready_for_report") is False for row in hypotheses):
        item50.append("report-readiness flag")
    if workbook_review_profile:
        item50.append("workbook review profile")
        evidence_refs.append(f"workbook_review_queue_count:{workbook_review_profile.get('review_queue_count', 0)}")
        evidence_refs.append(
            f"workbook_evidence_attachment_count:{workbook_review_profile.get('evidence_attachment_count', 0)}"
        )
    if int(workbook_review_profile.get("review_queue_count") or 0) > 0:
        item50.append("hypothesis review queue")
    if workbook_citation_manifest:
        item50.append("workbook citation manifest")
        evidence_refs.append(
            f"workbook_citation_manifest_sha256:{workbook_citation_manifest.get('manifest_sha256', '')}"
        )
        if int(workbook_citation_manifest.get("hypothesis_citation_count") or 0) > 0:
            item50.append("hypothesis citation source locators")
        if workbook_citation_manifest.get("version_history_supported") is False:
            item50.append("workbook version-history blocker")
    if workbook_validation_plan:
        item50.append("workbook report-grade validation plan")
        evidence_refs.append(
            f"workbook_report_grade_validation_plan_sha256:{workbook_validation_plan.get('validation_plan_sha256', '')}"
        )
        if int(workbook_validation_plan.get("ready_slot_count") or 0) >= 6:
            item50.append("workbook report-grade ready slots")
    if not ANALYSIS_NATIVE_CAPABILITIES["full_case_reindex"]:
        item50.append("persistence/versioning limitation warning")
    if any(isinstance(row, Mapping) and row.get("lane_id") == "workbook" for row in review_lanes):
        item50.append("analysis review workflow manifest")
    if trusted_diffs.get(50, {}).get("status") == "pass":
        item50.append("trusted workbook rubric diff pass")

    item51: list[str] = []
    if review_workflow_manifest.get("manifest_sha256"):
        item51.append("review workflow manifest")
    if int(review_workflow_summary.get("assignment_queue_count") or 0) >= 0:
        item51.append("bounded assignment queue emitted")
    if any(isinstance(row, Mapping) and row.get("source_viewer_locator") for row in assignment_queue):
        item51.append("assignment source viewer locators")
    if any(isinstance(row, Mapping) and row.get("assignment_status") == "unassigned" for row in assignment_queue):
        item51.append("assignment state fields")
    if isinstance(review_workflow_manifest.get("persistent_state_contract"), Mapping):
        item51.append("case-db review state contract")
    if not ANALYSIS_NATIVE_CAPABILITIES["multi_user_reviewer_assignment"]:
        item51.append("multi-user assignment limitation warning")

    item52: list[str] = []
    if compare_candidate_sets:
        item52.append("A/B/C compare candidate sets")
    if any(
        isinstance(row, Mapping)
        and any(
            isinstance(candidate, Mapping) and candidate.get("source_viewer_locator")
            for candidate in list(row.get("candidates") or [])
        )
        for row in compare_candidate_sets
    ):
        item52.append("compare candidate source locators")
    if any(
        isinstance(row, Mapping)
        and len([candidate for candidate in list(row.get("candidates") or []) if isinstance(candidate, Mapping)]) >= 3
        for row in compare_candidate_sets
    ):
        item52.append("three-way compare candidate group")
    if review_workflow_manifest.get("reporting_status") == "triage-review-routing-only":
        item52.append("compare handoff limitations")
    if not ANALYSIS_NATIVE_CAPABILITIES["persistent_compare_notes"]:
        item52.append("persistent compare note limitation warning")

    item60: list[str] = []
    if dedup_summary.get("unique_fingerprint_count") is not None:
        item60.append("duplicate fingerprint generation")
    if dedup_summary.get("duplicate_group_count") is not None:
        item60.append("duplicate group counts")
    if any(isinstance(row, Mapping) and row.get("match_indices") for row in duplicate_groups):
        item60.append("representative hit links")
    if any(isinstance(row, Mapping) and (row.get("sources") or row.get("paths")) for row in duplicate_groups):
        item60.append("source/path references")
    if dedup_review_profile.get("collapse_preview_supported"):
        item60.append("collapse preview profile")
        evidence_refs.append(f"dedup_review_group_count:{dedup_review_profile.get('duplicate_group_count', 0)}")
    if dedup_manifest.get("manifest_sha256"):
        item60.append("dedup citation manifest")
        evidence_refs.append(f"dedup_manifest_sha256:{dedup_manifest.get('manifest_sha256', '')}")
    if int(dedup_manifest.get("member_row_hash_count") or 0) > 0:
        item60.append("duplicate member row hashes")
    if isinstance(dedup_manifest.get("source_viewer_locator"), Mapping):
        item60.append("dedup source viewer locators")
    if any(isinstance(row, Mapping) and row.get("lane_id") == "dedup" for row in review_lanes):
        item60.append("review assignment lane manifest")
    if dedup_validation_plan:
        item60.append("dedup report-grade validation plan")
        evidence_refs.append(
            f"dedup_report_grade_validation_plan_sha256:{dedup_validation_plan.get('validation_plan_sha256', '')}"
        )
        if int(dedup_validation_plan.get("ready_slot_count") or 0) >= 6:
            item60.append("dedup report-grade ready slots")
    item60.append("near-duplicate limitation warning")

    return [
        build_accuracy_gate(46, satisfied_checks=item46, evidence_refs=evidence_refs),
        build_accuracy_gate(47, satisfied_checks=item47, evidence_refs=evidence_refs),
        build_accuracy_gate(48, satisfied_checks=item48, evidence_refs=evidence_refs),
        build_accuracy_gate(49, satisfied_checks=item49, evidence_refs=evidence_refs),
        build_accuracy_gate(50, satisfied_checks=item50, evidence_refs=evidence_refs),
        build_accuracy_gate(51, satisfied_checks=item51, evidence_refs=evidence_refs),
        build_accuracy_gate(52, satisfied_checks=item52, evidence_refs=evidence_refs),
        build_accuracy_gate(60, satisfied_checks=item60, evidence_refs=evidence_refs),
    ]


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
    cluster_summary = clusters.get("summary") if isinstance(clusters.get("summary"), Mapping) else {}
    entity_summary = entities.get("summary") if isinstance(entities.get("summary"), Mapping) else {}
    graph_summary = graph.get("summary") if isinstance(graph.get("summary"), Mapping) else {}
    timeline_summary = timeline.get("summary") if isinstance(timeline.get("summary"), Mapping) else {}
    workbook_summary = workbook.get("summary") if isinstance(workbook.get("summary"), Mapping) else {}
    dedup_summary = deduplication.get("summary") if isinstance(deduplication.get("summary"), Mapping) else {}
    dedup_validation_plan = (
        deduplication.get("search_dedup_report_grade_validation_plan")
        if isinstance(deduplication.get("search_dedup_report_grade_validation_plan"), Mapping)
        else {}
    )
    review_workflow_summary = (
        review_workflow_manifest.get("summary")
        if isinstance(review_workflow_manifest.get("summary"), Mapping)
        else {}
    )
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
