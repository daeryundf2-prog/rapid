"""Comparison of analysis rows with rows reviewed in a trusted tool."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..trusted_diff import compare_trusted_rows
from .identity import diff_value, stable_diff_key
from .policy import ANALYSIS_TRUSTED_DIFF_BLOCKERS, ANALYSIS_TRUSTED_TOOLS


def build_analysis_trusted_diff(
    number: int,
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    blocker = ANALYSIS_TRUSTED_DIFF_BLOCKERS.get(number, "analysis-trusted-diff-required")
    rapid_index = index_analysis_trusted_rows(number, rapid_rows)
    trusted_index = index_analysis_trusted_rows(number, trusted_rows)
    return compare_trusted_rows(
        rapid_index,
        trusted_index,
        trusted_tool=trusted_tool,
        recognized_tools=ANALYSIS_TRUSTED_TOOLS,
        mode="search-analysis-trusted-diff-v1",
        key_label="analysis_row_key",
        failed_decision="do-not-use-search-analysis-output-as-reviewed-finding",
        blockers=[blocker],
        identity={"family", "value", "type", "source", "target", "key", "fingerprint"},
        gap_id=f"#{number}",
    )


def index_analysis_trusted_rows(number: int, rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexers = {
        46: index_cluster_rows,
        47: index_entity_rows,
        48: index_graph_rows,
        49: index_timeline_rows,
        50: index_workbook_rows,
        60: index_dedup_rows,
    }
    return indexers.get(number, index_workbook_rows)(rows)


def index_cluster_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        family = diff_value(row.get("family"))
        value = diff_value(row.get("value") or row.get("label"))
        cluster_id = diff_value(row.get("cluster_id"))
        key = cluster_id or stable_diff_key("cluster", family, value)
        if not key:
            continue
        indexed[key] = {
            "family": family,
            "value": value,
            "match_count": diff_value(row.get("match_count")),
            "review_status": diff_value(row.get("review_status") or row.get("validation_status")),
        }
    return indexed


def index_entity_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        entity_type = diff_value(row.get("type") or row.get("entity_type"))
        value = diff_value(row.get("value") or row.get("entity"))
        key = stable_diff_key("entity", entity_type, value)
        if not value:
            continue
        indexed[key] = {
            "type": entity_type,
            "value": value,
            "source_count": diff_value(row.get("source_count") or row.get("count")),
            "review_status": diff_value(row.get("review_status") or row.get("merge_status")),
        }
    return indexed


def index_graph_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        source = diff_value(row.get("source") or row.get("from") or row.get("from_node"))
        target = diff_value(row.get("target") or row.get("to") or row.get("to_node"))
        edge_type = diff_value(row.get("type") or row.get("edge_type"))
        key = diff_value(row.get("edge_id")) or stable_diff_key("edge", source, target, edge_type)
        if not source and not target:
            continue
        indexed[key] = {
            "source": source,
            "target": target,
            "type": edge_type,
            "citation_count": diff_value(row.get("citation_count") or len(row.get("match_indices") or [])),
        }
    return indexed


def index_timeline_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        timestamp = diff_value(row.get("timestamp"))
        source = diff_value(row.get("source"))
        match_index = diff_value(row.get("match_index"))
        title = diff_value(row.get("title") or row.get("summary"))
        key = diff_value(row.get("event_id")) or stable_diff_key("timeline", timestamp, source, match_index, title)
        if not timestamp:
            continue
        indexed[key] = {
            "timestamp": timestamp,
            "source": source,
            "match_index": match_index,
            "title": title,
        }
    return indexed


def index_workbook_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        key_value = diff_value(row.get("key") or row.get("hypothesis_id") or row.get("title"))
        key = stable_diff_key("workbook", key_value)
        if not key_value:
            continue
        indexed[key] = {
            "key": key_value,
            "ready_for_report": diff_value(row.get("ready_for_report")),
            "evidence_count": diff_value(row.get("evidence_count") or len(row.get("evidence_cluster_ids") or [])),
            "review_status": diff_value(row.get("review_status") or row.get("status")),
        }
    return indexed


def index_dedup_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        group_id = diff_value(row.get("group_id"))
        fingerprint = diff_value(row.get("fingerprint"))
        key = group_id or stable_diff_key("dedup", fingerprint)
        if not key:
            continue
        indexed[key] = {
            "fingerprint": fingerprint,
            "match_count": diff_value(row.get("match_count")),
            "duplicate_resolution_status": diff_value(row.get("duplicate_resolution_status")),
            "review_action": diff_value(row.get("review_action")),
        }
    return indexed
