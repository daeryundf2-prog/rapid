"""TI review package for an existing indicator payload."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from .ti_feeds import load_ti_feeds, lookup_ti_enrichment
from .ti_policy import (
    DEFAULT_MAX_SOURCES_PER_INDICATOR,
    IOC_TI_GAP_ID,
    IndicatorSummaryError,
)
from .ti_validation import (
    attach_ioc_ti_indicator_manifests,
    build_ioc_ti_enrichment_manifest,
    build_ioc_ti_report_grade_validation_plan,
    ioc_ti_commercial_uplift_evidence,
    ioc_ti_core_accuracy_gates,
    ti_enrichment_assessment,
)


def build_indicator_ti_enrichment_package(
    indicators_payload: Mapping[str, object],
    *,
    ti_feeds: Sequence[Path],
    include_unmatched: bool = False,
    limit: int = 250,
) -> dict[str, object]:
    """Apply local TI feeds to an existing indicator payload for analyst review."""

    raw_indicators = indicators_payload.get("indicators")
    if not isinstance(raw_indicators, list):
        raise IndicatorSummaryError("indicators payload does not include an indicators list")
    if not ti_feeds:
        raise IndicatorSummaryError("at least one local TI feed is required")

    enrichment, ti_feed_sources = load_ti_feeds(ti_feeds)
    reviewed: list[dict[str, object]] = []
    matched_total = 0
    severity_counts: Counter[str] = Counter()
    type_counts: Counter[str] = Counter()
    for raw_item in raw_indicators:
        if not isinstance(raw_item, Mapping):
            continue
        indicator = dict(raw_item)
        hit = lookup_ti_enrichment(indicator, enrichment)
        type_counts[str(indicator.get("type") or "unknown")] += 1
        if hit:
            matched_total += 1
            indicator["ti_enrichment"] = dict(hit)
            indicator["risk_flags"] = sorted(set(indicator.get("risk_flags") or []) | {"ti-enriched"})
            indicator["ti_review_status"] = "feed-match-review-required"
            severity = str(hit.get("severity") or "unspecified")
            severity_counts[severity] += 1
        elif include_unmatched:
            indicator["ti_review_status"] = "no-feed-match"
        else:
            continue
        indicator["commercial_gap_ids"] = sorted(set(indicator.get("commercial_gap_ids") or []) | {IOC_TI_GAP_ID})
        indicator["ready_for_court_report"] = False
        reviewed.append(indicator)

    returned = reviewed[: max(limit, 0)] if limit else reviewed
    returned = attach_ioc_ti_indicator_manifests(returned)
    reviewed_for_manifest = attach_ioc_ti_indicator_manifests(reviewed)
    enrichment_manifest = build_ioc_ti_enrichment_manifest(
        indicators=reviewed_for_manifest,
        ti_feed_sources=ti_feed_sources,
        max_indicators=limit,
        max_sources_per_indicator=DEFAULT_MAX_SOURCES_PER_INDICATOR,
    )
    validation_plan = build_ioc_ti_report_grade_validation_plan(
        plan_context="api-review-package",
        indicators=reviewed_for_manifest,
        ti_feed_sources=ti_feed_sources,
        enrichment_manifest=enrichment_manifest,
        max_indicators=limit,
        max_sources_per_indicator=DEFAULT_MAX_SOURCES_PER_INDICATOR,
        trusted_diff=None,
    )
    core_accuracy_gates = ioc_ti_core_accuracy_gates(
        indicators=reviewed_for_manifest,
        ti_feed_sources=ti_feed_sources,
        enrichment_manifest=enrichment_manifest,
        validation_plan=validation_plan,
    )
    assessment = ti_enrichment_assessment(
        ti_feed_sources=ti_feed_sources,
        enrichment_manifest=enrichment_manifest,
        validation_plan=validation_plan,
    )
    uplift = ioc_ti_commercial_uplift_evidence(
        indicators=reviewed_for_manifest,
        ti_feed_sources=ti_feed_sources,
        core_accuracy_gates=core_accuracy_gates,
        assessment=assessment,
        max_indicators=limit,
        max_sources_per_indicator=DEFAULT_MAX_SOURCES_PER_INDICATOR,
        enrichment_manifest=enrichment_manifest,
        validation_plan=validation_plan,
    )
    return {
        "command": "indicator-ti-enrichment",
        "profile_version": "ioc-ti-enrichment-review-package-v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "local_only": True,
        "no_external_calls": True,
        "options": {
            "ti_feeds": [str(path) for path in ti_feeds],
            "include_unmatched": include_unmatched,
            "limit": limit,
        },
        "summary": {
            "source_indicator_count": len([item for item in raw_indicators if isinstance(item, Mapping)]),
            "matched_indicator_count": matched_total,
            "returned_indicator_count": len(returned),
            "ti_feed_count": len(ti_feed_sources),
            "type_counts": dict(type_counts),
            "severity_counts": dict(severity_counts),
            "commercial_gap_ids": [IOC_TI_GAP_ID],
            "commercial_grade_ready": False,
        },
        "ti_feed_sources": ti_feed_sources,
        "ioc_ti_enrichment_manifest": enrichment_manifest,
        "ioc_ti_enrichment_manifest_hash": enrichment_manifest["manifest_hash"],
        "ioc_ti_report_grade_validation_plan": validation_plan,
        "ioc_ti_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ti_enrichment_assessment": assessment,
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": uplift,
        "reportability_decision": uplift["reportability_decision"],
        "indicators": returned,
        "truncated": len(returned) < len(reviewed),
    }
