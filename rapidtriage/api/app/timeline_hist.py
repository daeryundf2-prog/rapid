"""Timeline density histogram for the interactive heatmap (R2-4).

Buckets all timeline events (not just the current page) by adaptive time
windows and per-source density so the frontend can render a time x artifact
heatmap without streaming every event to the browser.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping, Sequence

from ...core.filetime import LOCAL_TIMEZONE_LABELS
from .row_conditions import (
    DAY,
    RowConditions,
    event_family,
    parse_moment,
    records_day_only,
    row_is_partial,
)

HISTOGRAM_VERSION = "timeline-histogram-v1"
MIN_BUCKETS = 24
MAX_BUCKETS = 240
HARD_MAX_BUCKETS = 2000
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
DEFAULT_WINDOW_START = dt.datetime(1980, 1, 1, tzinfo=dt.timezone.utc)
DEFAULT_WINDOW_END = dt.datetime(2100, 1, 1, tzinfo=dt.timezone.utc)
MAX_SOURCE_ROWS = 12
# WHY: The run tree's named artifact families should fit before any are folded into ``__other__``.
MAX_FAMILY_ROWS = 64
SECOND = dt.timedelta(seconds=1)
FIRST_SECOND = (dt.datetime.min.replace(tzinfo=dt.timezone.utc) - EPOCH) // SECOND
PAST_LAST_SECOND = (dt.datetime.max.replace(tzinfo=dt.timezone.utc) - EPOCH) // SECOND + 1


def _boundary_iso(second: int) -> str:
    # The exclusive end after the final representable year (ISO expanded year, accepted by Date).
    if second >= PAST_LAST_SECOND:
        return "+010000-01-01T00:00:00+00:00"
    return (EPOCH + second * SECOND).isoformat()


def parse_event_timestamp(value: object) -> dt.datetime | None:
    """Parse a timeline event timestamp into an aware UTC datetime."""
    parsed = parse_moment(value)
    if parsed is None:
        return None
    try:
        return parsed.astimezone(dt.timezone.utc)
    except (OverflowError, ValueError, OSError):
        return None


def choose_bucket_seconds(span_seconds: float) -> int:
    """Pick an adaptive bucket width so the heatmap stays readable."""
    if span_seconds <= 0:
        return 3600
    for candidate in (300, 900, 1800, 3600, 21600, 86400, 604800, 2592000):
        if span_seconds / candidate <= MAX_BUCKETS:
            return candidate
    return int(span_seconds / MAX_BUCKETS) + 1


def _input_coverage(payload: Mapping[str, object]) -> dict[str, object]:
    """Run-wide input limitations, independent of the current event filter."""
    summary = payload.get("summary")
    summary = summary if isinstance(summary, Mapping) else {}
    declared = payload.get("partial_kinds", summary.get("partial_kinds"))
    kinds = {kind for kind in declared if isinstance(kind, str)} if isinstance(declared, list) else set()
    disclosures = summary.get("input_row_truncation")
    if isinstance(disclosures, Mapping):
        for kind, info in disclosures.items():
            if isinstance(info, Mapping) and (
                info.get("rows_with_truncation") or info.get("count_fields") or info.get("scan_coverage")
            ):
                kinds.add(kind)
    return {
        "inputs_partial": bool(kinds or payload.get("inputs_partial") or summary.get("inputs_partial")),
        "partial_input_kinds": sorted(kinds),
        "plan_status": payload.get("plan_status", summary.get("plan_status")),
    }


def _plot_bounds(
    conditions: RowConditions | None, start: dt.datetime, end: dt.datetime
) -> tuple[dt.datetime, dt.datetime | None]:
    return (
        conditions.time_from if conditions and conditions.time_from else start,
        conditions.time_until if conditions and conditions.time_to else end,
    )


def _time_exclusion(
    event: Mapping[str, object],
    timestamp: dt.datetime | None,
    start: dt.datetime,
    end: dt.datetime | None,
    *,
    exclude_unconfirmed: bool = True,
) -> str | None:
    if timestamp is None:
        return "unparsed"
    if exclude_unconfirmed and str(event.get("timezone") or "") in LOCAL_TIMEZONE_LABELS:
        return "unconfirmed"
    if timestamp < start or (end is not None and timestamp >= end):
        return "out_of_range"
    return None


def _event_time(event: Mapping[str, object], conditions: RowConditions | None) -> dt.datetime | None:
    """Where the event is drawn. A recorded day that began before the requested range is drawn at the range's start."""
    timestamp = parse_event_timestamp(event.get("timestamp"))
    start = conditions.time_from if conditions is not None else None
    if timestamp is not None and start is not None and timestamp < start and records_day_only(event, "timeline"):
        return start if start - timestamp < DAY else timestamp
    return timestamp


def histogram_page_rows(events: list[object], conditions: RowConditions | None) -> list[dict[str, object]]:
    """Aligned with the grid page. Client predicates can count rows using the server's UTC bins."""
    start, end = _plot_bounds(conditions, DEFAULT_WINDOW_START, DEFAULT_WINDOW_END)
    facts = []
    for event in events:
        if not isinstance(event, Mapping):
            facts.append({"time": "unparsed", "partial": False})
            continue
        timestamp = _event_time(event, conditions)
        exclusion = _time_exclusion(event, timestamp, start, end)
        time = (timestamp - EPOCH) // SECOND if timestamp is not None and exclusion is None else exclusion
        facts.append({"time": time, "partial": row_is_partial(event)})
    return facts


def _bucket_layout(parsed_events: Sequence[tuple[dt.datetime, str]]) -> tuple[int, int, int]:
    """``(first bucket start, bucket width, bucket count)`` in epoch seconds, covering every event."""
    start = min(ts for ts, _ in parsed_events)
    end = max(ts for ts, _ in parsed_events)
    span = max((end - start).total_seconds(), 1)
    bucket_seconds = choose_bucket_seconds(span)

    start_s = (start - EPOCH) // SECOND
    end_s = (end - EPOCH) // SECOND
    epoch_start = max(FIRST_SECOND, start_s - start_s % bucket_seconds)
    needed = (end_s - epoch_start) // bucket_seconds + 1
    if needed > MAX_BUCKETS:
        # Widen the bucket so every event index fits within the grid.
        bucket_seconds = (end_s - epoch_start) // MAX_BUCKETS + 1
        epoch_start = max(FIRST_SECOND, start_s - start_s % bucket_seconds)
        needed = (end_s - epoch_start) // bucket_seconds + 1
    available = (PAST_LAST_SECOND - epoch_start + bucket_seconds - 1) // bucket_seconds
    bucket_count = min(max(needed, MIN_BUCKETS), HARD_MAX_BUCKETS, available)
    return epoch_start, bucket_seconds, bucket_count


def _bucket_rows(
    counts: Sequence[int],
    grid: Mapping[tuple[int, str], int],
    source_names: Sequence[str],
    epoch_start: int,
    bucket_seconds: int,
) -> list[dict[str, object]]:
    buckets = []
    for index, count in enumerate(counts):
        bucket_start = epoch_start + index * bucket_seconds
        bucket_end = bucket_start + bucket_seconds
        by_source = {
            source: grid[(index, source)]
            for source in source_names
            if grid.get((index, source))
        }
        other = count - sum(by_source.values())
        if other > 0:
            by_source["__other__"] = other
        buckets.append(
            {
                "index": index,
                "start": _boundary_iso(bucket_start),
                "end": _boundary_iso(bucket_end),
                "count": count,
                "by_source": by_source,
            }
        )
    return buckets


def build_timeline_histogram(
    payload: Mapping[str, object],
    *,
    conditions: RowConditions | None = None,
    grid_scope: bool = False,
    max_source_rows: int = MAX_SOURCE_ROWS,
    window_start: dt.datetime = DEFAULT_WINDOW_START,
    window_end: dt.datetime = DEFAULT_WINDOW_END,
    instants_only: bool = False,
    group: str = "source",
) -> dict[str, object]:
    """Aggregate timeline events into time x source density buckets.

    ``grid_scope`` classifies zone-undetermined wall clocks apart from the buckets, even
    when the grid has no row conditions. Unscoped calls keep the legacy UTC interpretation.
    ``instants_only`` also excludes these wall clocks and supplies ``zone_undetermined_events``.
    ``time_undecided_rows`` counts the events only their unknown zone keeps out of ``from``/``to`` (``row_conditions``).

    ``group="kind"`` keys ``sources`` / ``by_source`` by artifact family (:func:`event_family`)
    instead of the event source; the buckets, counts and window are the same either way.
    """
    events = payload.get("events")
    if not isinstance(events, Sequence) or isinstance(events, (str, bytes)):
        events = []

    # A supplied bound replaces that side of the default plausibility window. The grid's
    # parsed upper bound is exclusive; None for a specified to means it covers the last year.
    plot_start, plot_end = _plot_bounds(conditions, window_start, window_end)
    exclude_unconfirmed = grid_scope or conditions is not None or instants_only
    parsed_events: list[tuple[dt.datetime, str]] = []
    matched = 0
    unparsed = 0
    unconfirmed = 0
    undecided = 0
    partial = 0
    out_of_range = 0
    oor_min: dt.datetime | None = None
    oor_max: dt.datetime | None = None
    for event in events:
        if conditions is not None:
            verdict = conditions.matches(event, "timeline") if isinstance(event, Mapping) else False
            undecided += verdict is None
            if not verdict:
                continue
        matched += 1
        if not isinstance(event, Mapping):
            unparsed += 1
            continue
        if (conditions is not None and conditions.partial) or row_is_partial(event):
            partial += 1
        timestamp = _event_time(event, conditions)
        exclusion = _time_exclusion(event, timestamp, plot_start, plot_end, exclude_unconfirmed=exclude_unconfirmed)
        if timestamp is None:
            unparsed += 1
            continue
        if exclusion == "unconfirmed":
            unconfirmed += 1
            continue
        if exclusion == "out_of_range":
            out_of_range += 1
            oor_min = timestamp if oor_min is None else min(oor_min, timestamp)
            oor_max = timestamp if oor_max is None else max(oor_max, timestamp)
            continue
        source = (
            event_family(event)
            if group == "kind"
            else str(event.get("source") or event.get("event_type") or "unknown")
        )
        parsed_events.append((timestamp, source))

    # Buckets are epoch-aligned and can straddle the guard or a requested window.
    # Clients intersect their display bars with these bounds before opening the grid.
    totals: dict[str, object] = {
        "supports_histogram_rows": True,
        "total_events": len(events),
        "matched_events": matched,
        "unconfirmed_events": unconfirmed,
        "unparsed_events": unparsed,
        "partial_events": partial,
        **_input_coverage(payload),
        "plot_start": plot_start.isoformat(),
        "plot_end": plot_end.isoformat() if plot_end else _boundary_iso(PAST_LAST_SECOND),
        "out_of_range_count": out_of_range,
        "out_of_range_min": oor_min.isoformat() if oor_min else None,
        "out_of_range_max": oor_max.isoformat() if oor_max else None,
        **({"zone_undetermined_events": unconfirmed} if instants_only else {}),
        **({"time_undecided_rows": undecided} if undecided else {}),
    }

    if not parsed_events:
        return {
            **totals,
            "profile_version": HISTOGRAM_VERSION,
            **({"group": group} if group != "source" else {}),
            "parsed_events": 0,
            "bucket_seconds": None,
            "bucket_count": 0,
            "range_start": None,
            "range_end": None,
            "sources": [],
            "buckets": [],
        }

    epoch_start, bucket_seconds, bucket_count = _bucket_layout(parsed_events)
    source_totals: dict[str, int] = {}
    grid: dict[tuple[int, str], int] = {}
    counts = [0] * bucket_count
    for timestamp, source in parsed_events:
        index = ((timestamp - EPOCH) // SECOND - epoch_start) // bucket_seconds
        if index < 0 or index >= bucket_count:
            continue
        source_totals[source] = source_totals.get(source, 0) + 1
        grid[(index, source)] = grid.get((index, source), 0) + 1
        counts[index] += 1

    top_sources = sorted(source_totals.items(), key=lambda item: (-item[1], item[0]))[:max_source_rows]
    source_names = [name for name, _ in top_sources]
    return {
        **totals,
        "profile_version": HISTOGRAM_VERSION,
        # WHY: The drilldown needs the artifact keys folded into ``__other__`` to filter its rows.
        **(
            {"group": group, "other_sources": sorted(set(source_totals) - set(source_names))}
            if group != "source"
            else {}
        ),
        "parsed_events": len(parsed_events),
        "bucket_seconds": bucket_seconds,
        "bucket_count": bucket_count,
        "range_start": _boundary_iso(epoch_start),
        "range_end": _boundary_iso(epoch_start + bucket_count * bucket_seconds),
        "max_bucket_count": max(counts) if counts else 0,
        "sources": [{"name": name, "count": count} for name, count in top_sources],
        "buckets": _bucket_rows(counts, grid, source_names, epoch_start, bucket_seconds),
    }
