"""Timeline of the timestamps found in search matches."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence

from .identity import stable_analysis_sha256, stable_id
from .policy import ANALYSIS_TRUSTED_DIFF_BLOCKERS, component_report_grade_assessment

TIMESTAMP_KEYS = {
    "timestamp",
    "event_at",
    "observed_at",
    "occurred_at",
    "modified_at",
    "created_at",
    "accessed_at",
    "visited_at",
    "last_visited_at",
    "started_at",
    "ended_at",
    "sent_at",
    "received_at",
    "deleted_at",
}
TIMELINE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "search-timeline-report-grade-validation-plan-v1"
TIMELINE_REPORT_GRADE_BLOCKERS = [
    "full-case-timeline-join-required",
    "timezone-skew-validation-required",
    "cursor-paged-timeline-required",
    "timeline-review-annotation-overlay-required",
    "timeline-known-answer-trusted-diff-required",
    "large-case-timeline-validation-required",
]


def build_correlated_timeline(
    matches: Sequence[Mapping[str, object]],
    *,
    max_events: int,
) -> dict[str, object]:
    events: list[dict[str, object]] = []
    for index, match in enumerate(matches):
        for timestamp_key, timestamp in iter_timestamps(match):
            events.append(
                {
                    "event_id": stable_id("analysis-event", index, timestamp_key, timestamp),
                    "timestamp": timestamp,
                    "timestamp_key": timestamp_key,
                    "match_index": index,
                    "source": str(match.get("source") or "unknown"),
                    "kind": str(match.get("kind") or ""),
                    "path": str(match.get("path") or ""),
                    "title": str(match.get("title") or match.get("path") or ""),
                    "summary": str(match.get("preview") or "")[:240],
                }
            )
    events.sort(key=lambda item: (timestamp_to_epoch(str(item["timestamp"])), str(item["source"]), str(item["path"])))
    original_event_count = len(events)
    truncated = len(events) > max_events
    events = events[:max_events]
    buckets = Counter(str(event["timestamp"])[:10] for event in events if str(event.get("timestamp")))
    correlation_profile = build_timeline_correlation_profile(
        events=events,
        original_event_count=original_event_count,
        max_events=max_events,
        truncated=truncated,
    )
    citation_manifest = build_timeline_citation_manifest(events=events, original_event_count=original_event_count)
    validation_plan = build_timeline_report_grade_validation_plan(
        events=events,
        timeline_correlation_profile=correlation_profile,
        timeline_citation_manifest=citation_manifest,
    )
    return {
        "summary": {
            "event_count": len(events),
            "date_bucket_count": len(buckets),
            "earliest_event_at": events[0]["timestamp"] if events else None,
            "latest_event_at": events[-1]["timestamp"] if events else None,
            "truncated": truncated,
            "event_page_count": int(correlation_profile.get("event_page_count") or 0),
            "missing_timezone_count": int(correlation_profile.get("missing_timezone_count") or 0),
            "event_citation_count": int(citation_manifest.get("event_citation_count") or 0),
            "source_viewer_locator_count": int(citation_manifest.get("source_viewer_locator_count") or 0),
            "timeline_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "timeline_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "commercial_gap_ids": ["#49"],
            "commercial_grade_ready": False,
        },
        "date_buckets": [{"date": date, "count": count} for date, count in sorted(buckets.items())],
        "events": events,
        "timeline_correlation_profile": correlation_profile,
        "timeline_citation_manifest": citation_manifest,
        "timeline_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "timeline_report_grade_validation_plan": validation_plan,
        "timeline_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_assessment": component_report_grade_assessment("#49", "correlated-timeline"),
    }


def build_timeline_correlation_profile(
    *,
    events: Sequence[Mapping[str, object]],
    original_event_count: int,
    max_events: int,
    truncated: bool,
) -> dict[str, object]:
    source_counts = Counter(str(event.get("source") or "unknown") for event in events)
    kind_counts = Counter(str(event.get("kind") or "unknown") for event in events)
    timezone_counts = Counter(timestamp_timezone_label(str(event.get("timestamp") or "")) for event in events)
    missing_timezone_count = int(timezone_counts.get("missing", 0))
    event_page_size = max(1, min(max_events, 250))
    event_page_count = (len(events) + event_page_size - 1) // event_page_size if events else 0
    return {
        "profile_version": "timeline-correlation-review-v1",
        "selected_track": "bounded-source-anchored-timeline-review",
        "original_event_count": original_event_count,
        "retained_event_count": len(events),
        "max_events": max_events,
        "truncated": truncated,
        "event_page_size": event_page_size,
        "event_page_count": event_page_count,
        "current_event_page": 1 if events else 0,
        "source_counts": dict(sorted(source_counts.items())),
        "kind_counts": dict(sorted(kind_counts.items())),
        "timezone_counts": dict(sorted(timezone_counts.items())),
        "missing_timezone_count": missing_timezone_count,
        "timezone_normalization_status": "utc-normalized-source-preserved",
        "source_anchor_required": True,
        "full_case_join_supported": False,
        "clock_skew_overlay_supported": False,
        "review_annotation_overlay_supported": False,
        "cursor_api_supported": False,
        "commercial_release_blocked": True,
        "reporting_status": "timeline-correlation-validation-required",
        "required_before_report": [
            "join timeline rows from the full Case DB instead of bounded search matches",
            "validate source timezone assumptions and clock skew against known-answer evidence",
            "persist analyst annotations and cursor state before using the timeline as reviewed case chronology",
        ],
    }


def build_timeline_citation_manifest(
    *,
    events: Sequence[Mapping[str, object]],
    original_event_count: int,
    event_limit: int = 500,
) -> dict[str, object]:
    event_entries: list[dict[str, object]] = []
    source_viewer_locator_count = 0
    missing_timezone_count = 0
    for index, event in enumerate(events[:event_limit], start=1):
        timestamp = str(event.get("timestamp") or "")
        timezone_label = timestamp_timezone_label(timestamp)
        if timezone_label == "missing":
            missing_timezone_count += 1
        locator = {
            "viewer": "search-timeline-event-source",
            "event_id": str(event.get("event_id") or ""),
            "match_index": event.get("match_index"),
            "source": str(event.get("source") or "unknown"),
            "path": str(event.get("path") or ""),
            "timestamp_key": str(event.get("timestamp_key") or ""),
        }
        source_viewer_locator_count += 1
        entry_payload = {
            "entry_index": index,
            "event_id": str(event.get("event_id") or ""),
            "timestamp": timestamp,
            "timestamp_key": str(event.get("timestamp_key") or ""),
            "timezone_label": timezone_label,
            "match_index": int(event.get("match_index") or 0),
            "source": str(event.get("source") or "unknown"),
            "kind": str(event.get("kind") or ""),
            "path_sha256": stable_analysis_sha256(str(event.get("path") or "")),
        }
        event_entries.append(
            {
                **entry_payload,
                "entry_hash": stable_analysis_sha256(entry_payload),
                "source_viewer_locator": locator,
                "validation_status": "candidate-timeline-event-citation",
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "search-timeline-citation-manifest-v1",
        "item_number": 49,
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-timeline-event-source-citations",
        "original_event_count": original_event_count,
        "event_citation_count": len(event_entries),
        "event_citation_cap": event_limit,
        "event_citations_truncated": len(events) > event_limit,
        "source_viewer_locator_count": source_viewer_locator_count,
        "missing_timezone_count": missing_timezone_count,
        "event_entries": event_entries,
        "full_case_join_supported": False,
        "cursor_api_supported": False,
        "clock_skew_overlay_supported": False,
        "review_annotation_overlay_supported": False,
        "passed_validation_check_ids": [
            "search-timeline-citation-manifest-emitted",
            "timeline-event-source-viewer-locators-built",
            "timeline-event-source-citations-built",
        ],
        "failed_validation_check_ids": [
            "full-case-timeline-join",
            "timezone-skew-validation",
            "cursor-paged-timeline",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[49],
        ],
        "commercial_blockers": [
            "full-case-timeline-join",
            "timezone-skew-validation",
            "cursor-paged-timeline",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[49],
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_analysis_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_timeline_report_grade_validation_plan(
    *,
    events: Sequence[Mapping[str, object]],
    timeline_correlation_profile: Mapping[str, object],
    timeline_citation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff or {}
    correlation_profile_hash = stable_analysis_sha256(timeline_correlation_profile)
    citation_manifest_hash = str(timeline_citation_manifest.get("manifest_sha256") or "")
    event_citation_count = int(timeline_citation_manifest.get("event_citation_count") or 0)
    source_viewer_locator_count = int(timeline_citation_manifest.get("source_viewer_locator_count") or 0)
    event_page_count = int(timeline_correlation_profile.get("event_page_count") or 0)
    missing_timezone_count = int(timeline_correlation_profile.get("missing_timezone_count") or 0)
    timezone_counts = (
        timeline_correlation_profile.get("timezone_counts")
        if isinstance(timeline_correlation_profile.get("timezone_counts"), Mapping)
        else {}
    )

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

    utc_normalized = bool(events) and all(
        "+" in str(event.get("timestamp", "")) or str(event.get("timestamp", "")).endswith("Z")
        for event in events
        if isinstance(event, Mapping)
    )
    validation_slots = [
        slot(
            "search-timeline-timestamp-extraction",
            ready=bool(events),
            evidence=f"event_count={len(events)}",
            blocker_id="search-timeline-events-required",
            operator_action="Run search analysis on timestamp-bearing results so timeline events are emitted.",
        ),
        slot(
            "search-timeline-utc-normalization",
            ready=utc_normalized,
            evidence=f"utc_normalized={utc_normalized} missing_timezone_count={missing_timezone_count}",
            blocker_id="search-timeline-utc-normalization-required",
            operator_action="Normalize source timestamps while preserving the original source timezone assumption.",
        ),
        slot(
            "search-timeline-correlation-profile-emitted",
            ready=timeline_correlation_profile.get("profile_version") == "timeline-correlation-review-v1",
            evidence=f"timeline_correlation_profile_sha256={correlation_profile_hash}",
            blocker_id="search-timeline-correlation-profile-required",
            operator_action="Regenerate analysis so timeline page/timezone metadata is available to reviewers.",
        ),
        slot(
            "search-timeline-citation-manifest-emitted",
            ready=bool(citation_manifest_hash),
            evidence=f"timeline_citation_manifest_sha256={citation_manifest_hash}",
            blocker_id="search-timeline-citation-manifest-required",
            operator_action="Generate the timeline citation manifest before using timeline output in a report.",
        ),
        slot(
            "search-timeline-event-source-viewer-locators",
            ready=event_citation_count > 0 and source_viewer_locator_count > 0,
            evidence=f"event_citation_count={event_citation_count} source_viewer_locator_count={source_viewer_locator_count}",
            blocker_id="search-timeline-event-source-viewer-locators-required",
            operator_action="Attach source viewer locators for every report candidate timeline event.",
        ),
        slot(
            "search-timeline-timezone-and-cursor-metadata",
            ready=event_page_count >= 1 and bool(timezone_counts),
            evidence=f"event_page_count={event_page_count} timezone_count_keys={len(timezone_counts)}",
            blocker_id="search-timeline-timezone-cursor-metadata-required",
            operator_action="Emit bounded cursor/page metadata and timezone distribution for timeline review.",
        ),
        slot(
            "search-timeline-full-case-join",
            ready=False,
            evidence="full_case_join_supported=false",
            blocker_id="full-case-timeline-join-required",
            operator_action="Join all Case DB artifact families before calling this case chronology.",
        ),
        slot(
            "search-timeline-timezone-skew-validation",
            ready=False,
            evidence="clock_skew_overlay_supported=false",
            blocker_id="timezone-skew-validation-required",
            operator_action="Validate timezone assumptions and device clock skew against known-answer evidence.",
        ),
        slot(
            "search-timeline-cursor-paged-api",
            ready=False,
            evidence="cursor_api_supported=false",
            blocker_id="cursor-paged-timeline-required",
            operator_action="Expose cursor-paged timeline APIs before opening large case-wide timelines.",
        ),
        slot(
            "search-timeline-review-annotation-overlay",
            ready=False,
            evidence="review_annotation_overlay_supported=false",
            blocker_id="timeline-review-annotation-overlay-required",
            operator_action="Persist analyst annotations, reviewed state, and source-row decisions on timeline events.",
        ),
        slot(
            "search-timeline-known-answer-trusted-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=ANALYSIS_TRUSTED_DIFF_BLOCKERS[49],
            operator_action="Attach a passing trusted timeline-order/source-citation diff before report use.",
        ),
        slot(
            "search-timeline-large-case-validation",
            ready=False,
            evidence="large_case_timeline_validation=false",
            blocker_id="large-case-timeline-validation-required",
            operator_action="Run large-case timeline validation and capture p95 latency, memory, and failure thresholds.",
        ),
    ]
    blockers = sorted(
        str(slot_row.get("blocker_id"))
        for slot_row in validation_slots
        if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
    )
    ready_slot_count = sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete")
    plan: dict[str, object] = {
        "profile_version": TIMELINE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 49,
        "gap_id": "#49",
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-source-anchored-timeline-report-validation",
        "event_count": len(events),
        "event_citation_count": event_citation_count,
        "source_viewer_locator_count": source_viewer_locator_count,
        "event_page_count": event_page_count,
        "missing_timezone_count": missing_timezone_count,
        "timeline_correlation_profile_sha256": correlation_profile_hash,
        "timeline_citation_manifest_sha256": citation_manifest_hash,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": len(blockers),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(TIMELINE_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage search <case> --query <keyword> --json",
            "rapidtriage cross-tool-validate --rapid-output search-results.json --reference-output <timeline-known-answer> --backlog-item 49 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-041-050-known-answer.json --limit 49 --json",
        ],
        "report_guidance": {
            "allowed_use": "bounded-search-result-timeline-triage-pivot",
            "forbidden_claim": "complete case chronology or validated device clock-skew finding",
            "required_disclaimer": (
                "Timeline rows are bounded to retained search hits and require full-case joins, timezone/skew "
                "validation, cursor-paged review, annotation state, trusted diffs, and large-case validation "
                "before report-grade chronology claims."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_analysis_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan


def timestamp_timezone_label(timestamp: str) -> str:
    if not timestamp:
        return "missing"
    if timestamp.endswith("Z"):
        return "UTC"
    if len(timestamp) >= 6 and timestamp[-6] in {"+", "-"} and timestamp[-3] == ":":
        return timestamp[-6:]
    return "missing"


def iter_timestamps(value: object, *, prefix: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_text = str(key)
            next_prefix = f"{prefix}.{key_text}" if prefix else key_text
            if key_text in TIMESTAMP_KEYS and isinstance(item, str):
                timestamp = normalize_timestamp(item)
                if timestamp:
                    yield next_prefix, timestamp
            if isinstance(item, (Mapping, list)):
                yield from iter_timestamps(item, prefix=next_prefix)
    elif isinstance(value, list):
        for index, item in enumerate(value[:100]):
            yield from iter_timestamps(item, prefix=f"{prefix}[{index}]")


def normalize_timestamp(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc).isoformat()


def timestamp_to_epoch(value: str) -> float:
    try:
        return dt.datetime.fromisoformat(value).timestamp()
    except ValueError:
        return float("-inf")
