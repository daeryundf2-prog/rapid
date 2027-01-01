"""Annotation summaries over matched items."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, MutableMapping, Sequence
from dataclasses import asdict

from .model import RuleSet

MAX_NAMED_SKIPPED_RULES = 5


def rule_set_record(rule_set: RuleSet) -> dict[str, object]:
    """The ``rule_set`` block of an output; ``skipped_rules`` is present only when rules were not applied."""
    record: dict[str, object] = {"path": rule_set.path, "format": rule_set.format, "rule_count": rule_set.rule_count}
    if rule_set.skipped_rules:
        record["skipped_rules"] = [asdict(item) for item in rule_set.skipped_rules]
    return record


def skipped_rules_message(rule_set: RuleSet | None) -> str:
    """Korean warning that names the rules which were not applied; empty when every rule was."""
    skipped = rule_set.skipped_rules if rule_set else ()
    if not skipped:
        return ""
    named = "; ".join(f"{item.rule}: {item.reason}" for item in skipped[:MAX_NAMED_SKIPPED_RULES])
    rest = len(skipped) - MAX_NAMED_SKIPPED_RULES
    return f"규칙 {len(skipped)}개는 지원하지 않는 구문이 있어 적용하지 않음 — {named}" + (
        f"; 외 {rest}개(전체 목록은 rule_set.skipped_rules)" if rest > 0 else ""
    )


def date_undecided_message(*payloads: Mapping[str, object]) -> str:
    """Korean warning about the records of ``payloads`` whose unknown time zone decides a dated rule; empty when there are none."""
    counts: Counter[str] = Counter()
    for payload in payloads:
        rule_set = payload.get("rule_set")
        for entry in rule_set.get("date_undecided") or () if isinstance(rule_set, Mapping) else ():
            counts[str(entry["rule"])] += int(entry["count"])
    if not counts:
        return ""
    named = "; ".join(f"{rule}: {count:,}건" for rule, count in counts.most_common(MAX_NAMED_SKIPPED_RULES))
    return f"시간대를 알 수 없어 날짜 규칙에 맞는지 정하지 못한 기록이 있어 표시하지 않음 — {named}" + (
        f"; 외 규칙 {len(counts) - MAX_NAMED_SKIPPED_RULES}개" if len(counts) > MAX_NAMED_SKIPPED_RULES else ""
    )


def apply_annotation_summary(payload: MutableMapping[str, object], annotation_summary: Mapping[str, object], rule_set: RuleSet) -> None:
    payload["rule_set"] = rule_set_record(rule_set)
    if undecided := annotation_summary.get("date_undecided"):
        payload["rule_set"]["date_undecided"] = [  # type: ignore[index]
            {"rule": rule, "count": count} for rule, count in sorted(undecided.items())  # type: ignore[attr-defined]
        ]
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
    return _annotation_summary(matched_rules, hit_counts)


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
    return _annotation_summary(matched_rules, hit_counts)


def _annotation_summary(matched_rules: set[str], hit_counts: Counter[tuple[str, str, str]]) -> dict[str, object]:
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
