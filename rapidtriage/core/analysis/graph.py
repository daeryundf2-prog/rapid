"""Relationship graph between matches, paths, keywords and entities."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path

from .identity import stable_analysis_sha256, stable_id
from .policy import ANALYSIS_TRUSTED_DIFF_BLOCKERS, component_report_grade_assessment

MAX_GRAPH_MATCH_NODES = 40
GRAPH_REPORT_GRADE_VALIDATION_PLAN_VERSION = "search-graph-report-grade-validation-plan-v1"
GRAPH_REPORT_GRADE_BLOCKERS = [
    "interactive-graph-canvas-required",
    "server-side-graph-paging-required",
    "saved-graph-layouts-required",
    "graph-source-citation-trusted-diff-required",
    "large-case-graph-performance-validation-required",
    "graph-independent-review-required",
]


def build_relationship_graph(
    matches: Sequence[Mapping[str, object]],
    *,
    entities: Sequence[Mapping[str, object]],
    max_edges: int,
) -> dict[str, object]:
    nodes: dict[str, dict[str, object]] = {}
    edges: list[dict[str, object]] = []
    entity_by_match: dict[int, list[Mapping[str, object]]] = defaultdict(list)
    for entity in entities:
        for index in entity.get("match_indices", []):
            if isinstance(index, int):
                entity_by_match[index].append(entity)

    for index, match in enumerate(matches[:MAX_GRAPH_MATCH_NODES]):
        match_id = stable_id("match", index, match.get("source"), match.get("path"), match.get("pointer"))
        nodes[match_id] = {
            "id": match_id,
            "type": "match",
            "label": str(match.get("title") or match.get("path") or f"match {index}"),
            "source": match.get("source"),
            "match_index": index,
        }
        path = str(match.get("path") or "")
        if path:
            path_id = stable_id("path", path)
            nodes.setdefault(path_id, {"id": path_id, "type": "path", "label": Path(path).name or path, "path": path})
            edges.append(graph_edge(match_id, path_id, "located-at", match=match, match_index=index))
        for keyword in match.get("matched_keywords", []):
            keyword_id = stable_id("keyword", keyword)
            nodes.setdefault(keyword_id, {"id": keyword_id, "type": "keyword", "label": str(keyword)})
            edges.append(graph_edge(match_id, keyword_id, "matched-keyword", match=match, match_index=index))
        for entity in entity_by_match.get(index, [])[:8]:
            entity_id = str(entity.get("entity_id"))
            nodes.setdefault(
                entity_id,
                {
                    "id": entity_id,
                    "type": str(entity.get("type") or "entity"),
                    "label": str(entity.get("value") or ""),
                    "count": entity.get("count"),
                },
            )
            edges.append(graph_edge(match_id, entity_id, "mentions", match=match, match_index=index))
        if len(edges) >= max_edges:
            edges = edges[:max_edges]
            break

    interaction_profile = build_graph_interaction_profile(
        nodes=list(nodes.values()),
        edges=edges,
        match_count=len(matches),
        max_edges=max_edges,
    )
    citation_manifest = build_graph_citation_manifest(nodes=list(nodes.values()), edges=edges)
    validation_plan = build_graph_report_grade_validation_plan(
        nodes=list(nodes.values()),
        edges=edges,
        graph_interaction_profile=interaction_profile,
        graph_citation_manifest=citation_manifest,
    )
    return {
        "summary": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "max_match_nodes": MAX_GRAPH_MATCH_NODES,
            "max_edges": max_edges,
            "truncated": len(matches) > MAX_GRAPH_MATCH_NODES or len(edges) >= max_edges,
            "source_citation_edge_count": int(interaction_profile.get("source_citation_edge_count") or 0),
            "graph_citation_edge_count": int(citation_manifest.get("edge_citation_count") or 0),
            "source_viewer_locator_count": int(citation_manifest.get("source_viewer_locator_count") or 0),
            "available_filter_count": len(interaction_profile.get("available_filters") or []),
            "edge_page_count": int(interaction_profile.get("edge_page_count") or 0),
            "graph_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "graph_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "commercial_gap_ids": ["#48"],
            "commercial_grade_ready": False,
        },
        "nodes": list(nodes.values()),
        "edges": edges,
        "graph_interaction_profile": interaction_profile,
        "graph_citation_manifest": citation_manifest,
        "graph_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "graph_report_grade_validation_plan": validation_plan,
        "graph_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_assessment": component_report_grade_assessment("#48", "relationship-graph"),
    }


def graph_edge(
    source_id: str,
    target_id: str,
    edge_type: str,
    *,
    match: Mapping[str, object],
    match_index: int,
) -> dict[str, object]:
    return {
        "edge_id": stable_id("edge", source_id, target_id, edge_type, match_index),
        "source": source_id,
        "target": target_id,
        "type": edge_type,
        "match_indices": [match_index],
        "citation_count": 1,
        "source_citation": {
            "match_index": match_index,
            "source": str(match.get("source") or "unknown"),
            "kind": str(match.get("kind") or ""),
            "path": str(match.get("path") or ""),
            "pointer": str(match.get("pointer") or ""),
            "title": str(match.get("title") or ""),
        },
        "validation_status": "candidate",
        "causal_proof": False,
    }


def build_graph_interaction_profile(
    *,
    nodes: Sequence[Mapping[str, object]],
    edges: Sequence[Mapping[str, object]],
    match_count: int,
    max_edges: int,
) -> dict[str, object]:
    node_type_counts = Counter(str(node.get("type") or "unknown") for node in nodes)
    edge_type_counts = Counter(str(edge.get("type") or "unknown") for edge in edges)
    available_filters = [
        {
            "filter_id": f"node-type:{node_type}",
            "label": f"Node type: {node_type}",
            "count": count,
            "field": "node.type",
            "value": node_type,
        }
        for node_type, count in sorted(node_type_counts.items())
    ]
    available_filters.extend(
        {
            "filter_id": f"edge-type:{edge_type}",
            "label": f"Edge type: {edge_type}",
            "count": count,
            "field": "edge.type",
            "value": edge_type,
        }
        for edge_type, count in sorted(edge_type_counts.items())
    )
    edge_page_size = max(1, min(max_edges, 100))
    edge_page_count = (len(edges) + edge_page_size - 1) // edge_page_size if edges else 0
    return {
        "profile_version": "relationship-graph-interaction-v1",
        "selected_track": "bounded-cited-graph-review",
        "match_count": match_count,
        "node_type_counts": dict(sorted(node_type_counts.items())),
        "edge_type_counts": dict(sorted(edge_type_counts.items())),
        "available_filters": available_filters,
        "edge_page_size": edge_page_size,
        "edge_page_count": edge_page_count,
        "current_edge_page": 1 if edges else 0,
        "source_citation_edge_count": sum(1 for edge in edges if edge.get("source_citation")),
        "saved_layout_supported": False,
        "server_side_paging_supported": False,
        "interactive_canvas_supported": False,
        "commercial_release_blocked": True,
        "reporting_status": "graph-source-citation-validation-required",
        "required_before_report": [
            "persist graph filters and analyst layout before treating graph state as reviewed evidence",
            "add server-side graph paging before opening very large case-wide relationship graphs",
            "validate every reported edge against source citations and trusted graph review diffs",
        ],
    }


def build_graph_citation_manifest(
    *,
    nodes: Sequence[Mapping[str, object]],
    edges: Sequence[Mapping[str, object]],
    edge_limit: int = 500,
) -> dict[str, object]:
    node_index = {str(node.get("id") or ""): node for node in nodes if node.get("id")}
    edge_entries: list[dict[str, object]] = []
    source_viewer_locator_count = 0
    for index, edge in enumerate(edges[:edge_limit], start=1):
        citation = edge.get("source_citation") if isinstance(edge.get("source_citation"), Mapping) else {}
        source_id = str(edge.get("source") or "")
        target_id = str(edge.get("target") or "")
        source_node = node_index.get(source_id, {})
        target_node = node_index.get(target_id, {})
        source_locator = {
            "viewer": "search-graph-edge-source",
            "edge_id": str(edge.get("edge_id") or ""),
            "match_index": citation.get("match_index"),
            "source": str(citation.get("source") or "unknown"),
            "path": str(citation.get("path") or ""),
            "pointer": str(citation.get("pointer") or ""),
        }
        if citation:
            source_viewer_locator_count += 1
        entry_payload = {
            "entry_index": index,
            "edge_id": str(edge.get("edge_id") or ""),
            "source_node_id": source_id,
            "target_node_id": target_id,
            "edge_type": str(edge.get("type") or ""),
            "source_node_type": str(source_node.get("type") or ""),
            "target_node_type": str(target_node.get("type") or ""),
            "citation_count": int(edge.get("citation_count") or 0),
            "causal_proof": bool(edge.get("causal_proof")),
        }
        edge_entries.append(
            {
                **entry_payload,
                "entry_hash": stable_analysis_sha256(entry_payload),
                "source_citation": {
                    "match_index": citation.get("match_index"),
                    "source": str(citation.get("source") or "unknown"),
                    "kind": str(citation.get("kind") or ""),
                    "path": str(citation.get("path") or ""),
                    "pointer": str(citation.get("pointer") or ""),
                    "title": str(citation.get("title") or ""),
                },
                "source_viewer_locator": source_locator,
                "validation_status": "candidate-graph-edge-citation",
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "search-graph-citation-manifest-v1",
        "item_number": 48,
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-graph-edge-source-citations",
        "node_count": len(nodes),
        "edge_citation_count": len(edge_entries),
        "edge_citation_cap": edge_limit,
        "edge_citations_truncated": len(edges) > edge_limit,
        "source_viewer_locator_count": source_viewer_locator_count,
        "edge_entries": edge_entries,
        "server_side_paging_supported": False,
        "saved_layout_supported": False,
        "causal_proof_supported": False,
        "passed_validation_check_ids": [
            "search-graph-citation-manifest-emitted",
            "graph-edge-source-viewer-locators-built",
            "graph-edge-source-citations-built",
        ],
        "failed_validation_check_ids": [
            "server-side-graph-paging",
            "saved-graph-layouts",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[48],
        ],
        "commercial_blockers": [
            "server-side-graph-paging",
            "saved-graph-layouts",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[48],
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_analysis_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_graph_report_grade_validation_plan(
    *,
    nodes: Sequence[Mapping[str, object]],
    edges: Sequence[Mapping[str, object]],
    graph_interaction_profile: Mapping[str, object],
    graph_citation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff or {}
    interaction_profile_hash = stable_analysis_sha256(graph_interaction_profile)
    citation_manifest_hash = str(graph_citation_manifest.get("manifest_sha256") or "")
    edge_citation_count = int(graph_citation_manifest.get("edge_citation_count") or 0)
    source_viewer_locator_count = int(graph_citation_manifest.get("source_viewer_locator_count") or 0)
    available_filter_count = len(graph_interaction_profile.get("available_filters") or [])
    edge_page_count = int(graph_interaction_profile.get("edge_page_count") or 0)

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    validation_slots = [
        slot(
            "search-graph-nodes-and-edges-built",
            ready=bool(nodes) and bool(edges),
            evidence=f"node_count={len(nodes)} edge_count={len(edges)}",
            blocker_id="search-graph-nodes-and-edges-required",
            operator_action="Run search analysis with enough matches/entities to emit relationship graph nodes and edges.",
        ),
        slot(
            "search-graph-interaction-profile-emitted",
            ready=graph_interaction_profile.get("profile_version") == "relationship-graph-interaction-v1",
            evidence=f"graph_interaction_profile_sha256={interaction_profile_hash}",
            blocker_id="search-graph-interaction-profile-required",
            operator_action="Regenerate analysis so graph filter/page metadata is available to the reviewer.",
        ),
        slot(
            "search-graph-citation-manifest-emitted",
            ready=bool(citation_manifest_hash),
            evidence=f"graph_citation_manifest_sha256={citation_manifest_hash}",
            blocker_id="search-graph-citation-manifest-required",
            operator_action="Generate the graph citation manifest before using graph output in a report.",
        ),
        slot(
            "search-graph-edge-source-viewer-locators",
            ready=edge_citation_count > 0 and source_viewer_locator_count > 0,
            evidence=f"edge_citation_count={edge_citation_count} source_viewer_locator_count={source_viewer_locator_count}",
            blocker_id="search-graph-edge-source-viewer-locators-required",
            operator_action="Attach source viewer locators for graph edge citations.",
        ),
        slot(
            "search-graph-filter-and-page-metadata",
            ready=available_filter_count > 0 and edge_page_count >= 1,
            evidence=f"available_filter_count={available_filter_count} edge_page_count={edge_page_count}",
            blocker_id="search-graph-filter-page-metadata-required",
            operator_action="Emit filter metadata and bounded edge page metadata for graph review.",
        ),
        slot(
            "search-graph-causal-proof-warning",
            ready=graph_citation_manifest.get("causal_proof_supported") is False,
            evidence=f"causal_proof_supported={graph_citation_manifest.get('causal_proof_supported')}",
            blocker_id="search-graph-causal-proof-warning-required",
            operator_action="Record that graph edges are candidate pivots, not causal proof.",
        ),
        slot(
            "search-graph-interactive-canvas",
            ready=False,
            evidence="interactive_canvas_supported=false",
            blocker_id="interactive-graph-canvas-required",
            operator_action="Add an interactive graph canvas with keyboard navigation and source-row opening.",
        ),
        slot(
            "search-graph-server-side-paging",
            ready=False,
            evidence="server_side_paging_supported=false",
            blocker_id="server-side-graph-paging-required",
            operator_action="Add server-side graph paging before opening large case-wide relationship graphs.",
        ),
        slot(
            "search-graph-saved-layouts",
            ready=False,
            evidence="saved_layout_supported=false",
            blocker_id="saved-graph-layouts-required",
            operator_action="Persist analyst graph layouts, filters, notes, and reviewer identity.",
        ),
        slot(
            "search-graph-trusted-source-citation-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=ANALYSIS_TRUSTED_DIFF_BLOCKERS[48],
            operator_action="Attach a passing graph source-citation review diff.",
        ),
        slot(
            "search-graph-large-case-performance-validation",
            ready=False,
            evidence="large_case_graph_performance_validation=false",
            blocker_id="large-case-graph-performance-validation-required",
            operator_action="Validate graph latency, memory, and paging behavior on large result sets.",
        ),
        slot(
            "search-graph-independent-review",
            ready=False,
            evidence="independent_review_signoff_present=false",
            blocker_id="graph-independent-review-required",
            operator_action="Attach independent reviewer signoff before relationship-graph wording.",
        ),
    ]
    blockers = sorted(
        {
            str(item.get("blocker_id"))
            for item in validation_slots
            if item.get("status") != "complete" and item.get("blocker_id")
        }
    )
    plan: dict[str, object] = {
        "profile_version": GRAPH_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 48,
        "gap_id": "#48",
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-source-cited-graph-report-validation",
        "node_count": len(nodes),
        "edge_count": len(edges),
        "edge_citation_count": edge_citation_count,
        "source_viewer_locator_count": source_viewer_locator_count,
        "available_filter_count": available_filter_count,
        "edge_page_count": edge_page_count,
        "graph_interaction_profile_sha256": interaction_profile_hash,
        "graph_citation_manifest_sha256": citation_manifest_hash,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for item in validation_slots if item.get("status") == "complete"),
        "blocking_slot_count": sum(1 for item in validation_slots if item.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(GRAPH_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage search <case-db-or-output> --keyword <keyword> --output search-results.json",
            "rapidtriage cross-tool-validate --rapid-output search-results.json --reference-output <graph-source-citation-review> --backlog-item 48 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-041-050-known-answer.json --limit 48 --json",
        ],
        "report_guidance": {
            "allowed_use": "bounded-source-cited-relationship-graph-pivot",
            "forbidden_claims": [
                "graph edges prove causality",
                "graph layout has been analyst-reviewed and persisted",
                "graph can scale to full-case relationship data without paging validation",
                "graph view is commercial-grade for large cases",
            ],
            "required_disclaimer": (
                "Graph edges are candidate source-cited pivots. Do not report graph relationships as reviewed "
                "findings until interactive review, server-side paging, saved layouts, trusted source-citation diff, "
                "large-case validation, and independent review are attached."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_analysis_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan
