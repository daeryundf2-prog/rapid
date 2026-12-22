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
    build_ioc_ti_evidence_fields,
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

    reviewed = attach_ioc_ti_indicator_manifests(reviewed)
    returned = reviewed[: max(limit, 0)] if limit else reviewed
    evidence = build_ioc_ti_evidence_fields(
        plan_context="api-review-package",
        indicators=reviewed,
        ti_feed_sources=ti_feed_sources,
        max_indicators=limit,
        max_sources_per_indicator=DEFAULT_MAX_SOURCES_PER_INDICATOR,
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
        **evidence,
        "reportability_decision": evidence["commercial_uplift_evidence"]["reportability_decision"],
        "indicators": returned,
        "truncated": len(returned) < len(reviewed),
    }
