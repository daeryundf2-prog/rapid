"""Timeline density histogram for the interactive heatmap (R2-4).

Buckets all timeline events (not just the current page) by adaptive time
windows and per-source density so the frontend can render a time x artifact
heatmap without streaming every event to the browser.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping, Sequence

from ...core.filetime import LOCAL_TIMEZONE_LABELS
from .row_conditions import event_family

ISO_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
)

HISTOGRAM_VERSION = "timeline-histogram-v1"
MIN_BUCKETS = 24
MAX_BUCKETS = 240
HARD_MAX_BUCKETS = 2000
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
DEFAULT_WINDOW_START = dt.datetime(1980, 1, 1, tzinfo=dt.timezone.utc)
DEFAULT_WINDOW_END = dt.datetime(2100, 1, 1, tzinfo=dt.timezone.utc)
MAX_SOURCE_ROWS = 12
# Families named per bucket for ``group=kind`` (the rest fold into ``__other__``): every family the
# run tree lists fits, so the console's 계열 개요 names each one with events.
MAX_FAMILY_ROWS = 64


def parse_event_timestamp(value: object) -> dt.datetime | None:
    """Parse a timeline event timestamp into an aware UTC datetime."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    parsed: dt.datetime | None = None
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError:
        for fmt in ISO_FORMATS:
            try:
                parsed = dt.datetime.strptime(normalized, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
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


def build_timeline_histogram(
    payload: Mapping[str, object],
    *,
    max_source_rows: int = MAX_SOURCE_ROWS,
    window_start: dt.datetime = DEFAULT_WINDOW_START,
    window_end: dt.datetime = DEFAULT_WINDOW_END,
    instants_only: bool = False,
    group: str = "source",
) -> dict[str, object]:
    """Aggregate timeline events into time x source density buckets.

    ``instants_only``: leave out the wall clocks whose zone the evidence does not establish
    (``timezone`` in ``LOCAL_TIMEZONE_LABELS``; by default they are bucketed as if UTC) and report
    how many as ``zone_undetermined_events`` — the buckets then count exactly the events a timeline
    time condition (``row_conditions.row_time``) can select (the console's 사건 기간 quick ranges).

    ``group="kind"`` keys ``sources`` / ``by_source`` by artifact family (:func:`event_family`)
    instead of the event source; the buckets, counts and window are the same either way.
    """
    events = payload.get("events")
    if not isinstance(events, Sequence) or isinstance(events, (str, bytes)):
        events = []

    parsed_events: list[tuple[dt.datetime, str]] = []
    unparsed = 0
    undetermined = 0
    out_of_range = 0
    oor_min: dt.datetime | None = None
    oor_max: dt.datetime | None = None
    for event in events:
        if not isinstance(event, Mapping):
            unparsed += 1
            continue
        timestamp = parse_event_timestamp(event.get("timestamp"))
        if timestamp is None:
            unparsed += 1
            continue
        if instants_only and str(event.get("timezone") or "") in LOCAL_TIMEZONE_LABELS:
            undetermined += 1
            continue
        if not window_start <= timestamp < window_end:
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

    oor_info: dict[str, object] = {
        "out_of_range_count": out_of_range,
        "out_of_range_min": oor_min.isoformat() if oor_min else None,
        "out_of_range_max": oor_max.isoformat() if oor_max else None,
        # Only on request: the default response keeps its keys.
        **({"zone_undetermined_events": undetermined} if instants_only else {}),
    }

    if not parsed_events:
        return {
            **oor_info,
            "profile_version": HISTOGRAM_VERSION,
            **({"group": group} if group != "source" else {}),
            "total_events": len(events),
            "parsed_events": 0,
            "unparsed_events": unparsed,
            "bucket_seconds": None,
            "bucket_count": 0,
            "range_start": None,
            "range_end": None,
            "sources": [],
            "buckets": [],
        }

    start = min(ts for ts, _ in parsed_events)
    end = max(ts for ts, _ in parsed_events)
    span = max((end - start).total_seconds(), 1)
    bucket_seconds = choose_bucket_seconds(span)

    start_s = int((start - EPOCH).total_seconds())
    end_s = int((end - EPOCH).total_seconds())
    epoch_start = start_s - start_s % bucket_seconds
    needed = (end_s - epoch_start) // bucket_seconds + 1
    if needed > MAX_BUCKETS:
        # Widen the bucket so every event index fits within the grid.
        bucket_seconds = (end_s - epoch_start) // MAX_BUCKETS + 1
        epoch_start = start_s - start_s % bucket_seconds
        needed = (end_s - epoch_start) // bucket_seconds + 1
    bucket_count = min(max(needed, MIN_BUCKETS), HARD_MAX_BUCKETS)

    source_totals: dict[str, int] = {}
    grid: dict[tuple[int, str], int] = {}
    counts = [0] * bucket_count
    for timestamp, source in parsed_events:
        index = (int((timestamp - EPOCH).total_seconds()) - epoch_start) // bucket_seconds
        if index < 0 or index >= bucket_count:
            continue
        source_totals[source] = source_totals.get(source, 0) + 1
        grid[(index, source)] = grid.get((index, source), 0) + 1
        counts[index] += 1

    top_sources = sorted(source_totals.items(), key=lambda item: (-item[1], item[0]))[:max_source_rows]
    source_names = [name for name, _ in top_sources]

    buckets = []
    for index in range(bucket_count):
        bucket_start = EPOCH + dt.timedelta(seconds=epoch_start + index * bucket_seconds)
        bucket_end = EPOCH + dt.timedelta(seconds=epoch_start + (index + 1) * bucket_seconds)
        by_source = {
            source: grid[(index, source)]
            for source in source_names
            if grid.get((index, source))
        }
        other = counts[index] - sum(by_source.values())
        if other > 0:
            by_source["__other__"] = other
        buckets.append(
            {
                "index": index,
                "start": bucket_start.isoformat(),
                "end": bucket_end.isoformat(),
                "count": counts[index],
                "by_source": by_source,
            }
        )

    return {
        **oor_info,
        "profile_version": HISTOGRAM_VERSION,
        # The default (source) response keeps its shape; an opt-in grouping says so, and names the
        # keys folded into `__other__` (the console's 기타 계열 preview and untimed list use them).
        **(
            {"group": group, "other_sources": sorted(set(source_totals) - set(source_names))}
            if group != "source"
            else {}
        ),
        "total_events": len(events),
        "parsed_events": len(parsed_events),
        "unparsed_events": unparsed,
        "bucket_seconds": bucket_seconds,
        "bucket_count": bucket_count,
        "range_start": (EPOCH + dt.timedelta(seconds=epoch_start)).isoformat(),
        "range_end": (EPOCH + dt.timedelta(seconds=epoch_start + bucket_count * bucket_seconds)).isoformat(),
        "max_bucket_count": max(counts) if counts else 0,
        "sources": [{"name": name, "count": count} for name, count in top_sources],
        "buckets": buckets,
    }
