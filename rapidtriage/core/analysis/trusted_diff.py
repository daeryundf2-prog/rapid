"""Comparison of analysis rows with rows reviewed in a trusted tool."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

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
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in ANALYSIS_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append(
                    {
                        "analysis_row_key": key,
                        "field": field,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "search-analysis-trusted-diff-v1",
        "gap_id": f"#{number}",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-search-analysis-output-as-reviewed-finding",
            "blockers": [] if status == "pass" else [blocker],
        },
    }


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
            "source_count": diff_value(row.get("source_count")),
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
