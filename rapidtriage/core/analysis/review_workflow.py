"""Reviewer assignment queue and compare candidate sets for analysis output."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .identity import stable_analysis_sha256, stable_id
from .policy import ANALYSIS_GAP_IDS

MAX_REVIEW_ASSIGNMENT_QUEUE = 60
MAX_COMPARE_CANDIDATE_SETS = 12
MAX_COMPARE_CANDIDATES_PER_SET = 3


def build_analysis_review_workflow_manifest(
    *,
    matches: Sequence[Mapping[str, object]],
    clusters: Mapping[str, object],
    entities: Mapping[str, object],
    graph: Mapping[str, object],
    timeline: Mapping[str, object],
    workbook: Mapping[str, object],
    deduplication: Mapping[str, object],
) -> dict[str, object]:
    """Create a bounded handoff manifest for analyst assignment and compare review."""
    assignment_queue: list[dict[str, object]] = []
    lanes: dict[str, dict[str, object]] = {}

    def add_lane(lane_id: str, label: str, *, gap_id: str, json_pointer: str) -> None:
        lanes.setdefault(
            lane_id,
            {
                "lane_id": lane_id,
                "label": label,
                "gap_id": gap_id,
                "json_pointer": json_pointer,
                "queue_count": 0,
                "priority_counts": {},
            },
        )

    def add_queue_row(
        *,
        lane_id: str,
        gap_id: str,
        source_id: str,
        title: str,
        priority: str,
        source_viewer_locator: Mapping[str, object],
        citation_refs: Sequence[str],
        recommended_actions: Sequence[str],
        count: int = 0,
    ) -> None:
        if len(assignment_queue) >= MAX_REVIEW_ASSIGNMENT_QUEUE:
            return
        priority = priority if priority in {"critical", "high", "normal", "low"} else "normal"
        row_core = {
            "lane_id": lane_id,
            "gap_id": gap_id,
            "source_id": source_id,
            "title": title[:180],
            "priority": priority,
            "count": count,
        }
        row = {
            "queue_id": stable_id("analysis-assignment", lane_id, gap_id, source_id, len(assignment_queue)),
            **row_core,
            "queue_position": len(assignment_queue) + 1,
            "review_state": "needs-review",
            "assignment_status": "unassigned",
            "recommended_assignee_role": "forensic-analyst",
            "source_viewer_locator": dict(source_viewer_locator),
            "citation_refs": list(citation_refs)[:8],
            "recommended_actions": list(recommended_actions)[:6],
            "report_candidate": False,
            "row_hash": stable_analysis_sha256(row_core),
        }
        assignment_queue.append(row)
        lane = lanes.setdefault(
            lane_id,
            {
                "lane_id": lane_id,
                "label": lane_id,
                "gap_id": gap_id,
                "json_pointer": "",
                "queue_count": 0,
                "priority_counts": {},
            },
        )
        lane["queue_count"] = int(lane.get("queue_count") or 0) + 1
        priority_counts = lane.setdefault("priority_counts", {})
        if isinstance(priority_counts, dict):
            priority_counts[priority] = int(priority_counts.get(priority) or 0) + 1

    add_lane("clusters", "Large result clusters", gap_id="#46", json_pointer="/analysis/clusters/cluster_review_profile")
    add_lane("entities", "Entity pivots", gap_id="#47", json_pointer="/analysis/entities/entity_review_profile")
    add_lane("graph", "Relationship graph edges", gap_id="#48", json_pointer="/analysis/graph/graph_citation_manifest")
    add_lane("timeline", "Timeline anchors", gap_id="#49", json_pointer="/analysis/timeline/timeline_citation_manifest")
    add_lane("workbook", "Hypothesis workbook", gap_id="#50", json_pointer="/analysis/workbook/workbook_review_profile")
    add_lane("dedup", "Duplicate search hits", gap_id="#60", json_pointer="/analysis/deduplication/dedup_review_profile")

    cluster_manifest = clusters.get("cluster_citation_manifest") if isinstance(clusters.get("cluster_citation_manifest"), Mapping) else {}
    for row in list((clusters.get("cluster_review_profile") or {}).get("review_queue") or [])[:12]:
        if not isinstance(row, Mapping):
            continue
        source_id = str(row.get("cluster_id") or "")
        add_queue_row(
            lane_id="clusters",
            gap_id="#46",
            source_id=source_id,
            title=str(row.get("label") or row.get("value") or "Cluster review"),
            priority=str(row.get("review_priority") or "normal"),
            count=int(row.get("match_count") or 0),
            source_viewer_locator={
                "viewer": "search-cluster-review",
                "cluster_id": source_id,
                "open_representative_first": True,
            },
            citation_refs=[f"cluster_citation_manifest_sha256:{cluster_manifest.get('manifest_sha256', '')}"],
            recommended_actions=[
                "Open representative hits.",
                "Decide whether this cluster is signal, noise, or duplicate context.",
                "Mark report candidates only after source-row verification.",
            ],
        )

    entity_manifest = entities.get("entity_citation_manifest") if isinstance(entities.get("entity_citation_manifest"), Mapping) else {}
    for row in list((entities.get("entity_review_profile") or {}).get("review_queue") or [])[:12]:
        if not isinstance(row, Mapping):
            continue
        source_id = str(row.get("entity_id") or "")
        add_queue_row(
            lane_id="entities",
            gap_id="#47",
            source_id=source_id,
            title=f"{row.get('type') or 'entity'} pivot",
            priority="high" if row.get("merge_split_candidate") else "normal",
            count=int(row.get("count") or 0),
            source_viewer_locator={
                "viewer": "search-entity-review",
                "entity_id": source_id,
                "raw_value_required_from_source": True,
            },
            citation_refs=[f"entity_citation_manifest_sha256:{entity_manifest.get('manifest_sha256', '')}"],
            recommended_actions=[
                "Review merge/split candidates.",
                "Open linked source rows.",
                "Record alias or account ownership only after analyst verification.",
            ],
        )

    graph_manifest = graph.get("graph_citation_manifest") if isinstance(graph.get("graph_citation_manifest"), Mapping) else {}
    for entry in list(graph_manifest.get("edge_entries") or [])[:12]:
        if not isinstance(entry, Mapping):
            continue
        add_queue_row(
            lane_id="graph",
            gap_id="#48",
            source_id=str(entry.get("edge_id") or entry.get("entry_hash") or ""),
            title=f"{entry.get('edge_type') or 'graph'} relationship",
            priority="normal",
            count=int(entry.get("citation_count") or 0),
            source_viewer_locator=entry.get("source_viewer_locator") if isinstance(entry.get("source_viewer_locator"), Mapping) else {},
            citation_refs=[f"graph_citation_manifest_sha256:{graph_manifest.get('manifest_sha256', '')}"],
            recommended_actions=[
                "Open the source citation for this edge.",
                "Validate that the edge is a pivot, not causal proof.",
                "Save reviewed relationships only with source citation.",
            ],
        )

    timeline_manifest = timeline.get("timeline_citation_manifest") if isinstance(timeline.get("timeline_citation_manifest"), Mapping) else {}
    for entry in list(timeline_manifest.get("event_entries") or [])[:12]:
        if not isinstance(entry, Mapping):
            continue
        priority = "high" if entry.get("timezone_label") == "missing" else "normal"
        add_queue_row(
            lane_id="timeline",
            gap_id="#49",
            source_id=str(entry.get("event_id") or entry.get("entry_hash") or ""),
            title=f"{entry.get('timestamp') or 'timeline'} event",
            priority=priority,
            count=1,
            source_viewer_locator=entry.get("source_viewer_locator") if isinstance(entry.get("source_viewer_locator"), Mapping) else {},
            citation_refs=[f"timeline_citation_manifest_sha256:{timeline_manifest.get('manifest_sha256', '')}"],
            recommended_actions=[
                "Verify source timestamp semantics.",
                "Check timezone and clock-skew assumptions.",
                "Annotate only verified chronology anchors.",
            ],
        )

    workbook_manifest = workbook.get("workbook_citation_manifest") if isinstance(workbook.get("workbook_citation_manifest"), Mapping) else {}
    for row in list((workbook.get("workbook_review_profile") or {}).get("review_queue") or [])[:12]:
        if not isinstance(row, Mapping):
            continue
        add_queue_row(
            lane_id="workbook",
            gap_id="#50",
            source_id=str(row.get("hypothesis_id") or ""),
            title=str(row.get("title") or "Hypothesis review"),
            priority="high" if int(row.get("evidence_count") or 0) else "normal",
            count=int(row.get("evidence_count") or 0),
            source_viewer_locator={
                "viewer": "search-workbook-hypothesis-review",
                "hypothesis_id": str(row.get("hypothesis_id") or ""),
                "open_requires_source_verification": True,
            },
            citation_refs=[f"workbook_citation_manifest_sha256:{workbook_manifest.get('manifest_sha256', '')}"],
            recommended_actions=[
                "Attach source-row evidence before promoting the hypothesis.",
                "Assign owner and review state.",
                "Keep draft wording out of reports until verified.",
            ],
        )

    dedup_manifest = deduplication.get("search_dedup_manifest") if isinstance(deduplication.get("search_dedup_manifest"), Mapping) else {}
    dedup_profile = deduplication.get("dedup_review_profile") if isinstance(deduplication.get("dedup_review_profile"), Mapping) else {}
    for row in list(dedup_profile.get("review_queue") or dedup_profile.get("review_groups") or [])[:8]:
        if not isinstance(row, Mapping):
            continue
        add_queue_row(
            lane_id="dedup",
            gap_id="#60",
            source_id=str(row.get("group_id") or ""),
            title="Duplicate hit review",
            priority="normal",
            count=int(row.get("match_count") or 0),
            source_viewer_locator={
                "viewer": "search-dedup-review",
                "group_id": str(row.get("group_id") or ""),
                "open_representative_first": True,
            },
            citation_refs=[f"dedup_manifest_sha256:{dedup_manifest.get('manifest_sha256', '')}"],
            recommended_actions=[
                "Open the representative hit.",
                "Confirm duplicates before suppression.",
                "Never suppress without persistent review state.",
            ],
        )

    compare_sets = build_analysis_compare_candidate_sets(
        matches=matches,
        clusters=clusters,
        deduplication=deduplication,
    )
    lane_rows = sorted(lanes.values(), key=lambda item: str(item.get("lane_id") or ""))
    manifest: dict[str, object] = {
        "manifest_version": "search-analysis-review-workflow-manifest-v1",
        "batch_id": "commercial-uplift-046-052-060",
        "commercial_gap_ids": ANALYSIS_GAP_IDS,
        "summary": {
            "match_count": len(matches),
            "review_lane_count": len(lane_rows),
            "assignment_queue_count": len(assignment_queue),
            "assignment_queue_cap": MAX_REVIEW_ASSIGNMENT_QUEUE,
            "assignment_queue_truncated": len(assignment_queue) >= MAX_REVIEW_ASSIGNMENT_QUEUE,
            "compare_candidate_set_count": len(compare_sets),
            "compare_candidate_set_cap": MAX_COMPARE_CANDIDATE_SETS,
        },
        "review_lanes": lane_rows,
        "assignment_queue": assignment_queue,
        "compare_candidate_sets": compare_sets,
        "persistent_state_contract": {
            "current_state": "manifest-only",
            "manifest_can_seed_case_db_review_queue": True,
            "case_db_required_for_report_claim": True,
            "required_state_fields": [
                "assignee",
                "review_state",
                "verification_state",
                "review_notes",
                "report_candidate",
                "decision_history",
            ],
        },
        "large_data_controls": {
            "assignment_queue_cap": MAX_REVIEW_ASSIGNMENT_QUEUE,
            "compare_candidate_set_cap": MAX_COMPARE_CANDIDATE_SETS,
            "compare_candidates_per_set_cap": MAX_COMPARE_CANDIDATES_PER_SET,
            "rows_use_source_pointers_not_full_payloads": True,
        },
        "passed_validation_check_ids": [
            "analysis-review-workflow-manifest-emitted",
            "bounded-review-assignment-queue-built",
            "review-source-viewer-locators-built",
            "abc-compare-candidate-sets-built",
            "case-db-state-contract-emitted",
        ],
        "failed_validation_check_ids": [
            "multi-user-review-assignment-server-required",
            "persistent-case-db-review-state-required",
            "web-three-pane-compare-ui-required",
            "persistent-compare-notes-required",
        ],
        "reporting_status": "triage-review-routing-only",
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_analysis_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_analysis_compare_candidate_sets(
    *,
    matches: Sequence[Mapping[str, object]],
    clusters: Mapping[str, object],
    deduplication: Mapping[str, object],
) -> list[dict[str, object]]:
    sets: list[dict[str, object]] = []
    seen_keys: set[str] = set()

    def add_set(*, reason: str, source_id: str, indices: Sequence[int], citation_refs: Sequence[str]) -> None:
        if len(sets) >= MAX_COMPARE_CANDIDATE_SETS:
            return
        clean_indices = []
        for index in indices:
            if isinstance(index, int) and 0 <= index < len(matches) and index not in clean_indices:
                clean_indices.append(index)
            if len(clean_indices) >= MAX_COMPARE_CANDIDATES_PER_SET:
                break
        if len(clean_indices) < 2:
            return
        dedupe_key = stable_analysis_sha256({"reason": reason, "indices": clean_indices})
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)
        candidates = [
            build_compare_candidate(match=matches[index], match_index=index, slot=slot)
            for slot, index in zip(("A", "B", "C"), clean_indices)
        ]
        set_core = {
            "reason": reason,
            "source_id": source_id,
            "candidate_match_indices": clean_indices,
            "candidate_count": len(candidates),
        }
        sets.append(
            {
                "compare_set_id": stable_id("analysis-compare-set", reason, source_id, len(sets)),
                **set_core,
                "mode": "abc" if len(candidates) >= 3 else "ab",
                "status": "candidate-not-reviewed",
                "baseline_slot": "A",
                "candidates": candidates,
                "citation_refs": list(citation_refs)[:8],
                "recommended_action": "Open in multi-evidence compare, verify hashes, then persist notes in Case DB.",
                "compare_set_hash": stable_analysis_sha256(set_core),
            }
        )

    dedup_manifest = deduplication.get("search_dedup_manifest") if isinstance(deduplication.get("search_dedup_manifest"), Mapping) else {}
    for group in list(deduplication.get("groups") or [])[:MAX_COMPARE_CANDIDATE_SETS]:
        if not isinstance(group, Mapping):
            continue
        add_set(
            reason="duplicate-search-hit-review",
            source_id=str(group.get("group_id") or ""),
            indices=[int(index) for index in list(group.get("match_indices") or []) if isinstance(index, int)],
            citation_refs=[f"dedup_manifest_sha256:{dedup_manifest.get('manifest_sha256', '')}"],
        )

    cluster_manifest = clusters.get("cluster_citation_manifest") if isinstance(clusters.get("cluster_citation_manifest"), Mapping) else {}
    for cluster in list(clusters.get("clusters") or [])[:MAX_COMPARE_CANDIDATE_SETS]:
        if not isinstance(cluster, Mapping):
            continue
        add_set(
            reason=f"cluster-{cluster.get('family') or 'unknown'}-representative-review",
            source_id=str(cluster.get("cluster_id") or ""),
            indices=[int(index) for index in list(cluster.get("match_indices") or []) if isinstance(index, int)],
            citation_refs=[f"cluster_citation_manifest_sha256:{cluster_manifest.get('manifest_sha256', '')}"],
        )
    return sets


def build_compare_candidate(*, match: Mapping[str, object], match_index: int, slot: str) -> dict[str, object]:
    core = {
        "match_index": match_index,
        "source": str(match.get("source") or "unknown"),
        "kind": str(match.get("kind") or ""),
        "path": str(match.get("path") or ""),
        "title": str(match.get("title") or match.get("path") or f"match-{match_index}"),
        "pointer": str(match.get("pointer") or ""),
    }
    return {
        "slot": slot,
        **core,
        "candidate_hash": stable_analysis_sha256(core),
        "source_viewer_locator": {
            "viewer": "search-result-source",
            "match_index": match_index,
            "source": core["source"],
            "path": core["path"],
            "pointer": core["pointer"],
        },
    }
