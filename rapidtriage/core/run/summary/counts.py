"""Headline counters of a run summary."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence


def derive_counts(payload: Mapping[str, object]) -> dict[str, object]:
    """Recompute the canonical ``summary.counts`` block for run summaries
    written before the block existed, using the same formulas as
    ``build_run_summary``.
    """
    inner = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    processing = payload.get("processing") if isinstance(payload.get("processing"), Mapping) else {}
    steps = [step for step in payload.get("steps", []) if isinstance(step, Mapping)] if isinstance(payload.get("steps"), list) else []
    outputs = payload.get("outputs") if isinstance(payload.get("outputs"), Mapping) else {}
    artifact_groups = inner.get("artifacts") if isinstance(inner.get("artifacts"), Mapping) else {}
    warning_rows = processing.get("warnings") if isinstance(processing.get("warnings"), list) else None
    if warning_rows is not None:
        step_warnings, step_notices = count_warning_levels(warning_rows)
    else:
        step_warnings, step_notices = int(processing.get("warning_count") or 0), 0
    parser_errors = sum(int(step.get("parser_error_count") or 0) for step in steps)
    indicators_step = next((step for step in steps if step.get("name") == "indicators"), {})
    return {
        "validation_issues": step_warnings + parser_errors,
        "validation_notices": step_notices,
        "validation_issue_breakdown": {
            "step_warnings": step_warnings,
            "step_notices": step_notices,
            "parser_errors": parser_errors,
        },
        "outputs": len(outputs),
        "artifacts": sum(
            int(group.get("artifact_count") or 0)
            for group in artifact_groups.values()
            if isinstance(group, Mapping)
        ),
        "docs": int(inner.get("document_match_count") or 0),
        "files": int(inner.get("file_candidate_count") or 0),
        "timeline_events": int(inner.get("timeline_event_count") or 0),
        "review_items": 0,
        "indicators": int(indicators_step.get("indicator_count") or 0),
    }


def count_warning_levels(warnings: Sequence[object]) -> tuple[int, int]:
    """``(warnings, notices)``: processing items at ``warning``/``failed``
    level are validation issues; ``notice`` items are disclosures only."""
    issues = notices = 0
    for item in warnings:
        level = str(item.get("level") or "") if isinstance(item, Mapping) else ""
        if level in ("warning", "failed"):
            issues += 1
        elif level == "notice":
            notices += 1
    return issues, notices


def manifest_provider_artifact_count(provider: Mapping[str, object]) -> int:
    """Rows of a manifest provider: inline ``artifacts`` or the summary count."""
    artifacts = provider.get("artifacts")
    if isinstance(artifacts, list):
        return len(artifacts)
    try:
        return int(provider.get("artifact_count") or 0)
    except (TypeError, ValueError):
        return 0


def count_artifact_types(providers: object) -> Counter[str]:
    counts: Counter[str] = Counter()
    if not isinstance(providers, list):
        return counts
    for provider in providers:
        if not isinstance(provider, dict):
            continue
        type_counts = provider.get("artifact_type_counts")
        if "artifacts" not in provider and isinstance(type_counts, Mapping):
            # Run manifests carry per-provider summaries, not row arrays.
            for artifact_type, count in type_counts.items():
                if artifact_type:
                    counts[str(artifact_type)] += int(count or 0)
            continue
        artifacts = provider.get("artifacts", [])
        if not isinstance(artifacts, list):
            continue
        for artifact in artifacts:
            if not isinstance(artifact, dict):
                continue
            artifact_type = artifact.get("artifact_type")
            if artifact_type:
                counts[str(artifact_type)] += 1
    return counts


def count_matched_keywords(results: object) -> Counter[str]:
    counts: Counter[str] = Counter()
    if not isinstance(results, list):
        return counts
    for result in results:
        if not isinstance(result, dict):
            continue
        for keyword in result.get("matched_keywords", []):
            counts[str(keyword)] += 1
    return counts
