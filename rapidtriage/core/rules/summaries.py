"""Annotation summaries over matched items."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, MutableMapping, Sequence

from .model import RuleSet


def apply_annotation_summary(payload: MutableMapping[str, object], annotation_summary: Mapping[str, object], rule_set: RuleSet) -> None:
    payload["rule_set"] = {
        "path": rule_set.path,
        "format": rule_set.format,
        "rule_count": rule_set.rule_count,
    }
    if annotation_summary["matched_rules"]:
        payload["matched_rules"] = annotation_summary["matched_rules"]
    if annotation_summary["ioc_hits"]:
        payload["ioc_hits"] = annotation_summary["ioc_hits"]
    summary = payload.get("summary")
    if isinstance(summary, dict):
        summary["matched_rule_count"] = int(annotation_summary["matched_rule_count"])
        summary["ioc_hit_count"] = int(annotation_summary["ioc_hit_count"])


def summarize_annotated_items(items: Sequence[Mapping[str, object]]) -> dict[str, object]:
    matched_rules: set[str] = set()
    hit_counts: Counter[tuple[str, str, str]] = Counter()
    for item in items:
        for rule_id in item.get("matched_rules", []):
            matched_rules.add(str(rule_id))
        for hit in item.get("ioc_hits", []):
            if not isinstance(hit, dict):
                continue
            hit_counts[(str(hit.get("rule_id", "")), str(hit.get("type", "")), str(hit.get("value", "")))] += 1
    return {
        "matched_rules": sorted(matched_rules),
        "matched_rule_count": len(matched_rules),
        "ioc_hits": [
            {
                "rule_id": rule_id,
                "type": hit_type,
                "value": value,
                "count": count,
            }
            for (rule_id, hit_type, value), count in sorted(hit_counts.items())
            if rule_id and hit_type and value
        ],
        "ioc_hit_count": int(sum(hit_counts.values())),
    }


def summarize_payload_annotations(*payloads: Mapping[str, object]) -> dict[str, object]:
    matched_rules: set[str] = set()
    hit_counts: Counter[tuple[str, str, str]] = Counter()
    for payload in payloads:
        for rule_id in payload.get("matched_rules", []):
            matched_rules.add(str(rule_id))
        for hit in payload.get("ioc_hits", []):
            if not isinstance(hit, dict):
                continue
            hit_counts[(str(hit.get("rule_id", "")), str(hit.get("type", "")), str(hit.get("value", "")))] += int(hit.get("count", 1))
    return {
        "matched_rules": sorted(matched_rules),
        "matched_rule_count": len(matched_rules),
        "ioc_hits": [
            {
                "rule_id": rule_id,
                "type": hit_type,
                "value": value,
                "count": count,
            }
            for (rule_id, hit_type, value), count in sorted(hit_counts.items())
            if rule_id and hit_type and value
        ],
        "ioc_hit_count": int(sum(hit_counts.values())),
    }
