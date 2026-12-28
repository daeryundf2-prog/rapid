"""Facets, histogram and time gaps, all read from the materialised result."""

from __future__ import annotations

import datetime as dt
import math
import sqlite3
from collections import Counter
from collections.abc import Mapping

from ..query import QueryError
from ..textutil import format_offset, ms_to_iso
from ..zone import local_ms, offset_seconds, offset_sql, wall_iso
from .compiler import AFTER_HOURS_END, AFTER_HOURS_START, after_hours_sql
from .values import ascii_lower

MAX_GAPS = 500
MAX_BUCKETS = 2000
FACET_LIMITS = (("domain", 50), ("collection", 10), ("artifact_type", 30), ("actor", 20), ("computer", 20))
TS_KIND_LIMIT = 30
BUCKETS = {"1m": 60, "5m": 300, "15m": 900, "1h": 3600, "6h": 21600, "1d": 86400, "1w": 604800}
AUTO_BUCKETS = (60, 300, 900, 1800, 3600, 21600, 86400, 604800, 2592000)
AUTO_MAX_BUCKETS = 240


# ---------------------------------------------------------------------------
# aggregates (all from temp.m, one predicate pass)
# ---------------------------------------------------------------------------


def choose_bucket(span_ms: int, requested: str) -> tuple[int, str | None]:
    """Bucket seconds for ``span_ms``; never more than ``MAX_BUCKETS`` buckets (widened with a warning)."""
    span = max(1, span_ms) / 1000
    if requested == "auto":
        for candidate in AUTO_BUCKETS:
            if span / candidate <= AUTO_MAX_BUCKETS:
                return candidate, None
        return math.ceil(span / AUTO_MAX_BUCKETS), None
    seconds = BUCKETS.get(requested)
    if seconds is None:
        raise QueryError(f"히스토그램 구간은 auto 또는 {', '.join(BUCKETS)} 중 하나여야 합니다")
    if span / seconds > MAX_BUCKETS - 2:
        # Two buckets of slack: the first bucket starts at an aligned boundary before the data.
        widened = max(seconds, math.ceil(span / (MAX_BUCKETS - 2)))
        return widened, f"히스토그램 구간이 {MAX_BUCKETS:,}개를 넘어 구간을 {widened:,}초로 넓혔습니다"
    return seconds, None


def _merge_case(counter: Counter[str]) -> Counter[str]:
    """Counts per name without ASCII case, as ``actor:`` / ``computer:`` compare; keyed by the most frequent spelling."""
    merged: dict[str, tuple[str, int]] = {}
    for name, count in sorted(counter.items(), key=lambda item: (-item[1], item[0])):
        shown, total = merged.get(ascii_lower(name), (name, 0))
        merged[ascii_lower(name)] = (shown, total + count)
    return Counter(dict(merged.values()))


def _facet_payload(counters: Mapping[str, Counter[str]], ts_kinds: Counter[str], *, exact: bool) -> dict[str, object]:
    payload: dict[str, object] = {"exact": exact}
    unlisted: dict[str, int] = {}
    for name, limit in FACET_LIMITS:
        counter = _merge_case(counters[name]) if name in {"actor", "computer"} else counters[name]
        ordered = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
        payload[name] = [{"key": key, "count": count} for key, count in ordered[:limit]]
        unlisted[name] = max(0, len(ordered) - limit)
    ordered_kinds = sorted(((key, count) for key, count in ts_kinds.items() if count > 0), key=lambda item: (-item[1], item[0]))
    payload["ts_kind"] = [{"key": key, "count": count} for key, count in ordered_kinds[:TS_KIND_LIMIT]]
    unlisted["ts_kind"] = max(0, len(ordered_kinds) - TS_KIND_LIMIT)
    payload["unlisted_values"] = unlisted
    order = ["exact", "domain", "collection", "artifact_type", "ts_kind", "actor", "computer", "unlisted_values"]
    return {key: payload[key] for key in order}


def _histogram_payload(
    buckets: Mapping[int, Counter[str]],
    spec: tuple[int, int, int, int, int],
    *,
    tz: dt.tzinfo,
    by_clock: bool,
    collapse: bool,
    exact: bool,
    after_hours: int,
) -> dict[str, object]:
    start, step, high, low, seconds = spec
    last = local_ms(tz, high) if by_clock else high
    count = min(MAX_BUCKETS, int((last - start) // step) + 1)  # choose_bucket keeps two buckets of slack
    series = []
    for index in range(count):
        by_domain = {key: value for key, value in sorted(buckets.get(index, Counter()).items()) if value > 0}
        begin = start + index * step
        series.append({"start": wall_iso(tz, begin) if by_clock else ms_to_iso(begin, tz), "count": sum(by_domain.values()), "by_domain": by_domain})
    return {
        "bucket_seconds": seconds,
        "range_start": ms_to_iso(low, tz),
        "range_end": ms_to_iso(high, tz),
        "tz": format_offset(dt.timedelta(seconds=offset_seconds(tz, high))),
        "buckets": series,
        "counts": "groups" if collapse else "rows",
        "exact": exact,
        "after_hours_count": after_hours,
        "after_hours": {"start_hour": AFTER_HOURS_START, "end_hour": AFTER_HOURS_END},
    }


def build_aggregates(
    connection: sqlite3.Connection,
    *,
    collapse: bool,
    facets: bool,
    bucket: str | None,
    tz: dt.tzinfo,
    time_range: tuple[int | None, int | None] | None,
    gap_seconds: int | None,
    warnings: list[str],
    exact: bool,
) -> tuple[dict[str, object] | None, dict[str, object] | None]:
    """Facets (one GROUP BY) and histogram (one GROUP BY) from ``temp.m`` -- never the live predicate.

    With ``collapse`` every count is of distinct groups: group-invariant facets count the
    groups' ``first`` rows; ``ts_kind``, histogram buckets and the after-hours count subtract
    the repeated rows of a group that fall in the same key (only ``doc_id != group_id`` rows
    can be such repeats, so the correction reads few rows).
    """
    first, final = connection.execute("SELECT MIN(ts), MAX(ts) FROM temp.m").fetchone()

    def after_hours_of(column: str) -> str:
        return f"({column} IS NOT NULL AND {after_hours_sql(column, offset_sql(tz, column, first, final))})"

    by_clock = False
    histogram_spec: tuple[int, int, int, int, int] | None = None  # (start, step, high, low, seconds)
    if bucket:
        row = connection.execute("SELECT MIN(ts), MAX(ts) FROM temp.m WHERE ts IS NOT NULL").fetchone()
        if row is not None and row[0] is not None:
            low, high = int(row[0]), int(row[1])
            if time_range is not None:
                # Only a top-level AND time window bounds the axis (under OR/NOT it does not bound the rows).
                low = time_range[0] if time_range[0] is not None else low
                high = time_range[1] if time_range[1] is not None else high
            seconds, warning = choose_bucket(max(1, high - low), bucket)
            if warning:
                warnings.append(warning)
            step = seconds * 1000
            # WHY: a day of the evidence clock has 23 or 25 hours when daylight saving changes, so buckets
            # longer than an hour follow the clock; shorter ones follow the UTC timestamp.
            by_clock = seconds > 3600
            offset = offset_seconds(tz, low) * 1000
            start = ((low + offset) // step) * step - (0 if by_clock else offset)
            histogram_spec = (start, step, high, low, seconds)
    if not facets and histogram_spec is None:
        return None, None

    def bucket_of(column: str) -> str:
        """SQL of the bucket index of ``column``; NULL outside the axis."""
        if histogram_spec is None:
            return "NULL"
        start, step, high, _low, _seconds = histogram_spec
        value = f"({column} + {offset_sql(tz, column, first, final)} * 1000)" if by_clock else column
        return f"CASE WHEN {value} >= {start} AND {column} <= {high} THEN ({value} - {start}) / {step} END"

    counters: dict[str, Counter[str]] = {name: Counter() for name, _limit in FACET_LIMITS}
    ts_kinds: Counter[str] = Counter()
    buckets: dict[int, Counter[str]] = {}
    after_hours = 0
    if facets:
        for domain, collection, artifact_type, actor, computer, ts_kind, number, firsts in connection.execute(
            "SELECT domain, collection, artifact_type, actor, computer, ts_kind, COUNT(*), SUM(first) FROM temp.m GROUP BY 1, 2, 3, 4, 5, 6"
        ):
            weight = int(firsts or 0) if collapse else int(number)
            for name, value in (("domain", domain), ("collection", collection), ("artifact_type", artifact_type), ("actor", actor), ("computer", computer)):
                if value:
                    counters[name][str(value)] += weight
            if ts_kind:
                ts_kinds[str(ts_kind)] += int(number)
    if histogram_spec is not None:
        for bucket_index, domain, number in connection.execute(
            f"SELECT {bucket_of('ts')} AS b, domain, COUNT(*) FROM temp.m GROUP BY 1, 2 HAVING b IS NOT NULL"
        ):
            buckets.setdefault(int(bucket_index), Counter())[str(domain)] += int(number)
        row = connection.execute(f"SELECT COUNT(*) FROM temp.m WHERE {after_hours_of('ts')}").fetchone()
        after_hours = int(row[0]) if row else 0
    if collapse:
        # Repeated rows of one group with the same key count once.
        repeat = "x.doc_id != x.group_id AND EXISTS (SELECT 1 FROM temp.m y WHERE y.group_id = x.group_id AND y.doc_id < x.doc_id AND {same})"
        if facets:
            for ts_kind, number in connection.execute(
                "SELECT x.ts_kind, COUNT(*) FROM temp.m x WHERE x.ts_kind != '' AND " + repeat.format(same="y.ts_kind = x.ts_kind") + " GROUP BY 1"
            ):
                ts_kinds[str(ts_kind)] -= int(number)
        if histogram_spec is not None:
            x_bucket, y_bucket = bucket_of("x.ts"), bucket_of("y.ts")
            for bucket_index, domain, number in connection.execute(
                f"SELECT {x_bucket} AS b, x.domain, COUNT(*) FROM temp.m x WHERE " + repeat.format(same=f"{y_bucket} = {x_bucket}") + " GROUP BY 1, 2"
            ):
                if bucket_index is not None:
                    buckets.setdefault(int(bucket_index), Counter())[str(domain)] -= int(number)
            dup_after = connection.execute(
                f"SELECT COUNT(*) FROM temp.m x WHERE {after_hours_of('x.ts')} AND " + repeat.format(same=after_hours_of("y.ts"))
            ).fetchone()
            after_hours -= int(dup_after[0]) if dup_after else 0
    if facets:
        # Count extra labels once per group, excluding any already counted
        # as a primary label on another matching time of that group.
        key = "group_id" if collapse else "doc_id"
        for primary, labels in connection.execute(
            f"SELECT group_concat(ts_kind), group_concat(ts_labels) FROM temp.m "
            f"WHERE {key} IN (SELECT {key} FROM temp.m WHERE ts_labels != '') GROUP BY {key}"
        ):
            ts_kinds.update(set(labels.split(",")) - set(primary.split(",")) - {""})
    facet_payload = _facet_payload(counters, ts_kinds, exact=exact) if facets else None
    histogram: dict[str, object] | None = None
    if histogram_spec is not None:
        histogram = _histogram_payload(buckets, histogram_spec, tz=tz, by_clock=by_clock, collapse=collapse, exact=exact, after_hours=after_hours)
        if gap_seconds is not None:
            histogram["gaps"], histogram["gaps_truncated"] = find_gaps(connection, gap_seconds, tz)
    return facet_payload, histogram


def find_gaps(connection: sqlite3.Connection, gap_seconds: int, tz: dt.tzinfo) -> tuple[list[dict[str, object]], bool]:
    """Silent stretches of at least ``gap_seconds`` between consecutive times of ``temp.m`` (SQL window), earliest
    ``MAX_GAPS`` first; and whether later ones were left out."""
    rows = connection.execute(
        "SELECT previous, ts FROM (SELECT ts, LAG(ts) OVER (ORDER BY ts) AS previous FROM (SELECT DISTINCT ts FROM temp.m WHERE ts IS NOT NULL)) "
        "WHERE previous IS NOT NULL AND ts - previous >= ? ORDER BY ts LIMIT ?",
        (gap_seconds * 1000, MAX_GAPS + 1),
    ).fetchall()
    gaps = [{"start": ms_to_iso(int(a), tz), "end": ms_to_iso(int(b), tz), "seconds": (int(b) - int(a)) // 1000} for a, b in rows[:MAX_GAPS]]
    return gaps, len(rows) > MAX_GAPS


EMPTY_FACETS = {"domain": [], "collection": [], "artifact_type": [], "ts_kind": [], "actor": [], "computer": [], "unlisted_values": {}}
