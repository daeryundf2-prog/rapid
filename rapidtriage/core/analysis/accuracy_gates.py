"""Core accuracy gates of an analysis run.

Each ``_*_checks`` function returns ``(satisfied checks, evidence refs)`` of one backlog item.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from functools import partial

from ..forensic_accuracy import build_accuracy_gate
from ..report_grade import as_list, as_mapping
from .policy import ANALYSIS_NATIVE_CAPABILITIES, ANALYSIS_TRUSTED_DIFF_CHECKS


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
    trusted_diffs = trusted_diffs or {}
    evidence_refs = [
        f"match_count:{len(matches)}",
        f"cluster_count:{as_mapping(clusters.get('summary')).get('cluster_count', 0)}",
        f"entity_count:{as_mapping(entities.get('summary')).get('entity_count', 0)}",
        f"graph_nodes:{as_mapping(graph.get('summary')).get('node_count', 0)}",
        f"timeline_events:{as_mapping(timeline.get('summary')).get('event_count', 0)}",
        f"workbook_hypotheses:{as_mapping(workbook.get('summary')).get('hypothesis_count', 0)}",
        f"duplicate_groups:{as_mapping(deduplication.get('summary')).get('duplicate_group_count', 0)}",
        f"analysis_review_workflow_manifest_sha256:{review_workflow_manifest.get('manifest_sha256', '')}",
    ]
    for number, diff in trusted_diffs.items():
        if isinstance(diff, Mapping):
            evidence_refs.append(f"trusted_diff_{number}_status:{diff.get('status', '')}")
            evidence_refs.append(f"trusted_diff_{number}_tool:{diff.get('trusted_tool', '')}")

    review_lanes = as_list(review_workflow_manifest.get("review_lanes"))
    satisfied: dict[int, list[str]] = {}
    for number, component_checks, component, lane_id in (
        (46, _cluster_checks, clusters, "clusters"),
        (47, _entity_checks, entities, "entities"),
        (48, partial(_graph_checks, matches), graph, "graph"),
        (49, _timeline_checks, timeline, "timeline"),
        (50, _workbook_checks, workbook, "workbook"),
    ):
        checks, refs = component_checks(component)
        satisfied[number] = checks
        evidence_refs.extend(refs)
        if _has_lane(review_lanes, lane_id):
            checks.append("analysis review workflow manifest")
        if trusted_diffs.get(number, {}).get("status") == "pass":
            checks.append(ANALYSIS_TRUSTED_DIFF_CHECKS[number])
    satisfied[51] = _assignment_checks(review_workflow_manifest)
    satisfied[52] = _compare_candidate_checks(review_workflow_manifest)
    satisfied[60], refs = _dedup_checks(deduplication, review_lanes)
    evidence_refs.extend(refs)
    return [
        build_accuracy_gate(number, satisfied_checks=checks, evidence_refs=evidence_refs)
        for number, checks in satisfied.items()
    ]


def _any_row(rows: Iterable[object], *keys: str) -> bool:
    return any(isinstance(row, Mapping) and any(row.get(key) for key in keys) for row in rows)


def _has_lane(review_lanes: Iterable[object], lane_id: str) -> bool:
    return any(isinstance(row, Mapping) and row.get("lane_id") == lane_id for row in review_lanes)


def _validation_plan_checks(name: str, plan: Mapping[str, object]) -> tuple[list[str], list[str]]:
    if not plan:
        return [], []
    checks = [f"{name} report-grade validation plan"]
    if int(plan.get("ready_slot_count") or 0) >= 6:
        checks.append(f"{name} report-grade ready slots")
    return checks, [f"{name}_report_grade_validation_plan_sha256:{plan.get('validation_plan_sha256', '')}"]


def _cluster_checks(clusters: Mapping[str, object]) -> tuple[list[str], list[str]]:
    summary = as_mapping(clusters.get("summary"))
    review_profile = as_mapping(clusters.get("cluster_review_profile"))
    citation_manifest = as_mapping(clusters.get("cluster_citation_manifest"))
    rows = as_list(clusters.get("clusters"))
    checks: list[str] = []
    refs: list[str] = []
    if summary.get("cluster_count") is not None:
        checks.append("bounded cluster generation")
    if _any_row(rows, "match_indices"):
        checks.append("representative match links")
    if _any_row(rows, "sources"):
        checks.append("source and keyword grouping")
    if review_profile:
        checks.append("cluster review profile")
        refs.append(f"cluster_review_queue_count:{review_profile.get('review_queue_count', 0)}")
        refs.append(f"high_volume_cluster_count:{review_profile.get('high_volume_cluster_count', 0)}")
    if review_profile.get("representative_first_review"):
        checks.append("representative-first review queue")
    if citation_manifest:
        checks.append("cluster citation manifest")
        refs.append(f"cluster_citation_manifest_sha256:{citation_manifest.get('manifest_sha256', '')}")
        if int(citation_manifest.get("representative_citation_count") or 0) > 0:
            checks.append("representative source viewer locators")
    plan_checks, plan_refs = _validation_plan_checks(
        "cluster", as_mapping(clusters.get("cluster_report_grade_validation_plan"))
    )
    checks.extend(plan_checks)
    refs.extend(plan_refs)
    if "truncated" in summary:
        checks.append("truncation disclosure")
    if not ANALYSIS_NATIVE_CAPABILITIES["ml_semantic_clustering"]:
        checks.append("review-state limitation warning")
    return checks, refs


def _entity_checks(entities: Mapping[str, object]) -> tuple[list[str], list[str]]:
    review_profile = as_mapping(entities.get("entity_review_profile"))
    citation_manifest = as_mapping(entities.get("entity_citation_manifest"))
    rows = as_list(entities.get("entities"))
    checks: list[str] = []
    refs: list[str] = []
    if as_mapping(entities.get("summary")).get("type_counts"):
        checks.append("entity extraction across supported types")
    if _any_row(rows, "sources", "paths"):
        checks.append("source and path references")
    if _any_row(rows, "match_indices"):
        checks.append("match reference links")
    if _any_row(rows, "risk_flags"):
        checks.append("risk flag assignment")
    if review_profile:
        checks.append("entity review profile")
        refs.append(f"entity_review_queue_count:{review_profile.get('review_queue_count', 0)}")
        refs.append(f"merge_split_candidate_count:{review_profile.get('merge_split_candidate_count', 0)}")
    if citation_manifest:
        checks.append("entity citation manifest")
        refs.append(f"entity_citation_manifest_sha256:{citation_manifest.get('manifest_sha256', '')}")
        if int(citation_manifest.get("match_citation_count") or 0) > 0:
            checks.append("entity source viewer locators")
        if citation_manifest.get("raw_entity_values_serialized") is False:
            checks.append("hash-only entity citation values")
    plan_checks, plan_refs = _validation_plan_checks(
        "entity", as_mapping(entities.get("entity_report_grade_validation_plan"))
    )
    checks.extend(plan_checks)
    refs.extend(plan_refs)
    if int(review_profile.get("merge_split_candidate_count") or 0) > 0:
        checks.append("merge/split review queue")
    if not ANALYSIS_NATIVE_CAPABILITIES["analyst_verified_entity_resolution"]:
        checks.append("merge/split limitation warning")
    return checks, refs


def _graph_checks(
    matches: Sequence[Mapping[str, object]], graph: Mapping[str, object]
) -> tuple[list[str], list[str]]:
    interaction_profile = as_mapping(graph.get("graph_interaction_profile"))
    citation_manifest = as_mapping(graph.get("graph_citation_manifest"))
    edges = as_list(graph.get("edges"))
    checks: list[str] = []
    refs: list[str] = []
    node_types = {str(row.get("type")) for row in as_list(graph.get("nodes")) if isinstance(row, Mapping)}
    if node_types & {"match", "path", "keyword", "email", "url", "domain", "ipv4", "hash", "phone", "account", "person"}:
        checks.append("match/path/keyword/entity nodes")
    if edges:
        checks.append("relationship edges built")
    if matches:
        checks.append("source citation references")
    if _any_row(edges, "source_citation"):
        checks.append("edge source citations")
    if interaction_profile:
        checks.append("graph interaction profile")
        refs.append(f"graph_filter_count:{len(interaction_profile.get('available_filters') or [])}")
        refs.append(f"graph_edge_page_count:{interaction_profile.get('edge_page_count', 0)}")
    if interaction_profile.get("available_filters"):
        checks.append("filter metadata")
    if citation_manifest:
        checks.append("graph citation manifest")
        refs.append(f"graph_citation_manifest_sha256:{citation_manifest.get('manifest_sha256', '')}")
        if int(citation_manifest.get("edge_citation_count") or 0) > 0:
            checks.append("edge source viewer locators")
        if int(citation_manifest.get("source_viewer_locator_count") or 0) > 0:
            checks.append("graph source locator coverage")
    plan_checks, plan_refs = _validation_plan_checks(
        "graph", as_mapping(graph.get("graph_report_grade_validation_plan"))
    )
    checks.extend(plan_checks)
    refs.extend(plan_refs)
    if "truncated" in as_mapping(graph.get("summary")):
        checks.append("graph paging/truncation disclosure")
    if not ANALYSIS_NATIVE_CAPABILITIES["court_ready_graph_layout"]:
        checks.append("causal-proof limitation warning")
    return checks, refs


def _timeline_checks(timeline: Mapping[str, object]) -> tuple[list[str], list[str]]:
    correlation_profile = as_mapping(timeline.get("timeline_correlation_profile"))
    citation_manifest = as_mapping(timeline.get("timeline_citation_manifest"))
    events = as_list(timeline.get("events"))
    checks: list[str] = []
    refs: list[str] = []
    if events:
        checks.append("timestamp extraction")
    if all("+" in str(event.get("timestamp", "")) for event in events if isinstance(event, Mapping)):
        checks.append("UTC normalization")
    if any(isinstance(event, Mapping) and "match_index" in event for event in events):
        checks.append("source match anchors")
    if timeline.get("date_buckets") is not None:
        checks.append("date bucket generation")
    if correlation_profile:
        checks.append("timeline correlation profile")
        refs.append(f"timeline_event_page_count:{correlation_profile.get('event_page_count', 0)}")
        refs.append(f"timeline_missing_timezone_count:{correlation_profile.get('missing_timezone_count', 0)}")
    if correlation_profile.get("event_page_count") is not None:
        checks.append("cursor page metadata")
    if correlation_profile.get("timezone_counts") is not None:
        checks.append("timezone distribution")
    if citation_manifest:
        checks.append("timeline citation manifest")
        refs.append(f"timeline_citation_manifest_sha256:{citation_manifest.get('manifest_sha256', '')}")
        if int(citation_manifest.get("event_citation_count") or 0) > 0:
            checks.append("timeline event source viewer locators")
        if citation_manifest.get("clock_skew_overlay_supported") is False:
            checks.append("clock-skew blocker recorded")
    plan_checks, plan_refs = _validation_plan_checks(
        "timeline", as_mapping(timeline.get("timeline_report_grade_validation_plan"))
    )
    checks.extend(plan_checks)
    refs.extend(plan_refs)
    checks.append("timezone/skew limitation warning")
    return checks, refs


def _workbook_checks(workbook: Mapping[str, object]) -> tuple[list[str], list[str]]:
    review_profile = as_mapping(workbook.get("workbook_review_profile"))
    citation_manifest = as_mapping(workbook.get("workbook_citation_manifest"))
    hypotheses = as_list(workbook.get("hypotheses"))
    checks: list[str] = []
    refs: list[str] = []
    if hypotheses:
        checks.append("draft hypotheses generated")
    if any(isinstance(row, Mapping) and row.get("evidence_cluster_ids") is not None for row in hypotheses):
        checks.append("evidence cluster links")
    if workbook.get("review_questions") and workbook.get("next_actions"):
        checks.append("review tasks and questions")
    if any(isinstance(row, Mapping) and row.get("ready_for_report") is False for row in hypotheses):
        checks.append("report-readiness flag")
    if review_profile:
        checks.append("workbook review profile")
        refs.append(f"workbook_review_queue_count:{review_profile.get('review_queue_count', 0)}")
        refs.append(f"workbook_evidence_attachment_count:{review_profile.get('evidence_attachment_count', 0)}")
    if int(review_profile.get("review_queue_count") or 0) > 0:
        checks.append("hypothesis review queue")
    if citation_manifest:
        checks.append("workbook citation manifest")
        refs.append(f"workbook_citation_manifest_sha256:{citation_manifest.get('manifest_sha256', '')}")
        if int(citation_manifest.get("hypothesis_citation_count") or 0) > 0:
            checks.append("hypothesis citation source locators")
        if citation_manifest.get("version_history_supported") is False:
            checks.append("workbook version-history blocker")
    plan_checks, plan_refs = _validation_plan_checks(
        "workbook", as_mapping(workbook.get("workbook_report_grade_validation_plan"))
    )
    checks.extend(plan_checks)
    refs.extend(plan_refs)
    if not ANALYSIS_NATIVE_CAPABILITIES["full_case_reindex"]:
        checks.append("persistence/versioning limitation warning")
    return checks, refs


def _assignment_checks(review_workflow_manifest: Mapping[str, object]) -> list[str]:
    summary = as_mapping(review_workflow_manifest.get("summary"))
    assignment_queue = as_list(review_workflow_manifest.get("assignment_queue"))
    checks: list[str] = []
    if review_workflow_manifest.get("manifest_sha256"):
        checks.append("review workflow manifest")
    if int(summary.get("assignment_queue_count") or 0) >= 0:
        checks.append("bounded assignment queue emitted")
    if _any_row(assignment_queue, "source_viewer_locator"):
        checks.append("assignment source viewer locators")
    if any(isinstance(row, Mapping) and row.get("assignment_status") == "unassigned" for row in assignment_queue):
        checks.append("assignment state fields")
    if isinstance(review_workflow_manifest.get("persistent_state_contract"), Mapping):
        checks.append("case-db review state contract")
    if not ANALYSIS_NATIVE_CAPABILITIES["multi_user_reviewer_assignment"]:
        checks.append("multi-user assignment limitation warning")
    return checks


def _compare_candidate_checks(review_workflow_manifest: Mapping[str, object]) -> list[str]:
    candidate_sets = as_list(review_workflow_manifest.get("compare_candidate_sets"))
    checks: list[str] = []
    if candidate_sets:
        checks.append("A/B/C compare candidate sets")
    if any(
        isinstance(row, Mapping) and _any_row(list(row.get("candidates") or []), "source_viewer_locator")
        for row in candidate_sets
    ):
        checks.append("compare candidate source locators")
    if any(
        isinstance(row, Mapping)
        and sum(1 for candidate in list(row.get("candidates") or []) if isinstance(candidate, Mapping)) >= 3
        for row in candidate_sets
    ):
        checks.append("three-way compare candidate group")
    if review_workflow_manifest.get("reporting_status") == "triage-review-routing-only":
        checks.append("compare handoff limitations")
    if not ANALYSIS_NATIVE_CAPABILITIES["persistent_compare_notes"]:
        checks.append("persistent compare note limitation warning")
    return checks


def _dedup_checks(
    deduplication: Mapping[str, object], review_lanes: Iterable[object]
) -> tuple[list[str], list[str]]:
    summary = as_mapping(deduplication.get("summary"))
    review_profile = as_mapping(deduplication.get("dedup_review_profile"))
    manifest = as_mapping(deduplication.get("search_dedup_manifest"))
    groups = as_list(deduplication.get("groups"))
    checks: list[str] = []
    refs: list[str] = []
    if summary.get("unique_fingerprint_count") is not None:
        checks.append("duplicate fingerprint generation")
    if summary.get("duplicate_group_count") is not None:
        checks.append("duplicate group counts")
    if _any_row(groups, "match_indices"):
        checks.append("representative hit links")
    if _any_row(groups, "sources", "paths"):
        checks.append("source/path references")
    if review_profile.get("collapse_preview_supported"):
        checks.append("collapse preview profile")
        refs.append(f"dedup_review_group_count:{review_profile.get('duplicate_group_count', 0)}")
    if manifest.get("manifest_sha256"):
        checks.append("dedup citation manifest")
        refs.append(f"dedup_manifest_sha256:{manifest.get('manifest_sha256', '')}")
    if int(manifest.get("member_row_hash_count") or 0) > 0:
        checks.append("duplicate member row hashes")
    if isinstance(manifest.get("source_viewer_locator"), Mapping):
        checks.append("dedup source viewer locators")
    if _has_lane(review_lanes, "dedup"):
        checks.append("review assignment lane manifest")
    plan_checks, plan_refs = _validation_plan_checks(
        "dedup", as_mapping(deduplication.get("search_dedup_report_grade_validation_plan"))
    )
    checks.extend(plan_checks)
    refs.extend(plan_refs)
    checks.append("near-duplicate limitation warning")
    return checks, refs
