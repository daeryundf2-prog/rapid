from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from .filetime import (
    FILETIME_TICKS_PER_SECOND,
    LOCAL_TIMEZONE_LABELS,
    bound_unit,
    datetime_to_filetime,
    event_timestamp_utc_ticks,
    filetime_to_iso_7,
    is_date_only,
)
from .local_paths import output_conflicts
from .run_summary_file import RUN_SUMMARY_NAME
from .search import load_run_summary
from .timeline import event_sort_key, event_types, event_utc_ticks
from .timeline.times import has_day_precision

DATE_ONLY = "date-only"
ZONE_UTC_INSTANT = "utc-instant"
ZONE_UNDETERMINED = "wall-clock-zone-undetermined"
TIME_UNREADABLE = "timestamp-unreadable"
# A wall clock of undetermined zone is UTC + offset for some offset in [-12:00, +14:00]:
# it can fall inside a UTC range [start, end] only when it lies in [start - 12 h, end + 14 h].
_MAX_WEST_TICKS = 12 * 3600 * FILETIME_TICKS_PER_SECOND
_MAX_EAST_TICKS = 14 * 3600 * FILETIME_TICKS_PER_SECOND
_OFFSET_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


class TimelineExportError(ValueError):
    """Raised when a unified timeline export cannot be built."""


def build_unified_timeline_export(
    run_output: Path,
    *,
    start: str | None = None,
    end: str | None = None,
    source: str | None = None,
    event_type: str | None = None,
    reviewed_status: str | None = None,
    limit: int = 0,
    assume_local_timezone: str | None = None,
    output: Path | None = None,
) -> dict[str, object]:
    """Normalized timeline of a completed run.

    ``start``/``end`` are UTC instants (text without an offset is UTC) compared as integer 100 ns
    ticks; ``end`` covers the whole unit it is written to, a date the whole day. A wall
    clock whose zone the evidence does not establish (``timezone`` such as
    ``local-unknown``) is never decided against them: it leaves ``events`` and,
    when some UTC offset could put it inside the range, is listed in
    ``zone_undetermined_events``; an event whose time cannot be read is listed in
    ``unreadable_time_events``. ``assume_local_timezone`` (``+09:00`` or an
    IANA name) converts such wall clocks under that stated assumption instead;
    the result goes to ``assumed_utc``/``assumed_timezone`` and decides the
    range, and the source ``timestamp`` stays as written.
    """
    if limit < 0:
        raise TimelineExportError("limit must be 0 (every event) or a positive number of events")
    if reviewed_status:
        # WHY: provenance: the timeline of a run is written before any review, so every event would count as unreviewed.
        raise TimelineExportError(
            "a run timeline cannot be filtered by review status: its events carry no review marks, the case database "
            "holds them (use case-search --review-status)"
        )
    for name, bound in (("start", start), ("end", end)):
        if bound and event_utc_ticks({"timestamp": bound}) is None:
            raise TimelineExportError(f"{name} is not an ISO 8601 time: {bound!r}")
    summary = load_run_summary(run_output)
    outputs = summary.get("outputs") if isinstance(summary.get("outputs"), Mapping) else {}
    timeline_path = Path(str(outputs.get("timeline") or ""))
    if output is not None:
        summary_path = run_output / RUN_SUMMARY_NAME if run_output.is_dir() else run_output
        if output_conflicts(output, [summary_path, timeline_path]):
            raise TimelineExportError(f"timeline export overlaps an input or has other hard links: {output}")
    if not timeline_path.is_file():
        raise TimelineExportError("run output does not include a readable timeline JSON")
    timeline_payload = json.loads(timeline_path.read_text(encoding="utf-8"))
    raw_events = timeline_payload.get("events") if isinstance(timeline_payload, Mapping) else None
    if not isinstance(raw_events, list):
        raise TimelineExportError("timeline JSON does not contain events")
    assumed_zone = _assumed_zone(assume_local_timezone)

    filters = {
        "start": start,
        "end": end,
        "source": source,
        "event_type": event_type,
        "reviewed_status": reviewed_status,
        "limit": limit,
        "assume_local_timezone": assume_local_timezone,
    }
    events = [
        normalize_event(event, index=index + 1, assumed_zone=assumed_zone)
        for index, event in enumerate(raw_events)
        if isinstance(event, Mapping)
    ]
    lower = event_utc_ticks({"timestamp": start}) if start else None
    upper = _end_ticks(end) if end else None
    ranged = lower is not None or upper is not None

    def inside(tick: int) -> bool:
        return (lower is None or lower <= tick) and (upper is None or tick <= upper)

    undetermined: list[dict[str, object]] = []
    unreadable: list[dict[str, object]] = []
    kept: list[dict[str, object]] = []
    for event in events:
        if source and event["source"] != source:
            continue
        if event_type and event_type not in event_types(event["raw"]):
            continue
        if not ranged:
            kept.append(event)
            continue
        if event["zone_status"] == TIME_UNREADABLE:
            unreadable.append(event)
            continue
        candidates = event.get("assumed_utc_candidate_ticks")
        if isinstance(candidates, list):
            if all(inside(tick) for tick in candidates):
                kept.append(event)
            elif any(inside(tick) for tick in candidates):
                undetermined.append(event)
            continue
        unknown = event["timezone"] in LOCAL_TIMEZONE_LABELS and "assumed_utc_ticks" not in event
        if event["zone_status"] == DATE_ONLY or unknown:
            span = _possible_ticks(event, assumed_zone)
            if span is None:
                unreadable.append(event)
                continue
            first, last = span
            # WHY: A timestamp in a DST gap has no valid instant even with an assumed zone.
            if event["zone_status"] == DATE_ONLY and (not unknown or assumed_zone is not None) and inside(first) and inside(last):
                kept.append(event)
            elif (lower is None or last >= lower) and (upper is None or first <= upper):
                undetermined.append(event)
            continue
        if inside(_event_ticks(event)):
            kept.append(event)
    events = kept
    # Integer UTC 100 ns ticks decide order (string order of ISO text with
    # different fraction lengths/offsets is not time order).
    events.sort(key=_range_sort_key)
    matched_count = len(events)
    if limit:
        events = events[:limit]
    for event in (*events, *undetermined):
        event.pop("assumed_utc_ticks", None)
        event.pop("assumed_utc_candidate_ticks", None)

    return {
        "command": "timeline-export",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_output": str(Path(run_output).expanduser().resolve()),
        "filters": filters,
        "summary": {
            "event_count": len(events),
            "matched_event_count": matched_count,
            "omitted_by_limit_count": matched_count - len(events),
            "unreadable_event_count": sum(1 for event in raw_events if not isinstance(event, Mapping)),
            "source_counts": count_by(events, "source"),
            "event_type_counts": count_by(events, "event_type"),
            "earliest_event_at": _range_endpoint(events),
            "latest_event_at": _range_endpoint(reversed(events)),
            "range_filter": {
                "applied": ranged,
                "basis": "utc-100ns-ticks",
                "zone_undetermined_policy": (
                    "assumed-timezone" if assumed_zone is not None else "excluded-listed-separately"
                ),
                "assumed_timezone": assumed_zone[1] if assumed_zone is not None else None,
                "zone_undetermined_event_count": len(undetermined),
                "unreadable_time_event_count": len(unreadable),
                "note": (
                    "시간대가 확정되지 않은 현지 시각은 UTC 범위로 판정하지 않습니다. 범위 밖으로 빼고, "
                    "UTC 오프셋 -12:00~+14:00 중 어느 값으로든 범위에 들 수 있는 행은 "
                    "zone_undetermined_events에 따로 둡니다. assume_local_timezone을 주면 그 가정으로 "
                    "환산한 값(assumed_utc)으로 판정합니다. 읽을 수 없는 시각은 범위로 판정하지 않고 "
                    "unreadable_time_events에 따로 둡니다. 날짜만 있으면 하루 전체가 범위 안에 들어야 하며 "
                    "일부만 겹치면 zone_undetermined_events에 따로 둡니다."
                ),
            },
        },
        "events": events,
        "zone_undetermined_events": undetermined,
        "unreadable_time_events": unreadable,
    }


def normalize_event(
    event: Mapping[str, object],
    *,
    index: int,
    assumed_zone: tuple[dt.tzinfo, str] | None = None,
) -> dict[str, object]:
    timestamp = str(event.get("timestamp") or "")
    source = str(event.get("source") or "unknown")
    event_type = str(event.get("event_type") or "observed")
    path = str(event.get("path") or event.get("target") or "")
    summary = str(event.get("summary") or event.get("description") or event_type)
    event_id = stable_event_id(timestamp, source, event_type, path, summary, index)
    timezone = str(event.get("timezone") or "")
    if event_utc_ticks({"timestamp": timestamp}) is None:
        zone_status = TIME_UNREADABLE
    elif has_day_precision(event) or is_date_only(timestamp):
        zone_status = DATE_ONLY
    else:
        zone_status = ZONE_UNDETERMINED if timezone in LOCAL_TIMEZONE_LABELS else ZONE_UTC_INSTANT
    normalized: dict[str, object] = {
        "event_id": event_id,
        "timestamp": timestamp,
        "timestamp_kind": timestamp_kind(event_type, str(event.get("timestamp_kind") or "")),
        "source_timestamp_kind": str(event.get("timestamp_kind") or ""),
        "timezone": timezone or None,
        "zone_status": zone_status,
        "source": source,
        "event_type": event_type,
        "path": path,
        "summary": summary,
        "review_status": str(event.get("review_status") or "unreviewed"),
        "confidence": event.get("confidence", None),
        "details": event.get("details") if isinstance(event.get("details"), Mapping) else {},
        "raw": dict(event),
    }
    if zone_status == DATE_ONLY and timezone in LOCAL_TIMEZONE_LABELS and assumed_zone is not None:
        normalized["assumed_timezone"] = assumed_zone[1]
    if zone_status == ZONE_UNDETERMINED and assumed_zone is not None:
        candidates = _assumed_utc_candidates(timestamp, assumed_zone[0])
        if candidates is not None:
            normalized["assumed_timezone"] = assumed_zone[1]
            if len(candidates) == 1:
                normalized["assumed_utc"] = filetime_to_iso_7(candidates[0])
                normalized["assumed_utc_ticks"] = candidates[0]
                normalized["assumed_utc_status"] = "single-instant"
            elif candidates:
                # A repeated hour: both instants, neither chosen; the range keeps
                # the row only when every candidate is inside it.
                normalized["assumed_utc_candidates"] = [filetime_to_iso_7(ticks) for ticks in candidates]
                normalized["assumed_utc_candidate_ticks"] = candidates
                normalized["assumed_utc_status"] = "ambiguous-repeated-local-time"
            else:
                normalized["assumed_utc_status"] = "nonexistent-local-time"
    return normalized


def stable_event_id(timestamp: str, source: str, event_type: str, path: str, summary: str, index: int) -> str:
    digest = hashlib.sha256(f"{timestamp}|{source}|{event_type}|{path}|{summary}|{index}".encode("utf-8", "surrogatepass")).hexdigest()
    return f"evt-{digest[:16]}"


def timestamp_kind(event_type: str, source_kind: str = "") -> str:
    """Coarse class of an event time: from the event's own kind, or from the event type when it has none."""
    # WHY: an event type starts with its artifact type, so "artifact-execution-pca-last-written" would read as a run timestamp.
    lowered = (source_kind or event_type).lower()
    if "eventlog" in event_type.lower() and source_kind in ("", "event"):
        return "event-created"
    if lowered == "run" or lowered.startswith(("run-", "last-run")):
        return "executed"
    if "mft-modified" in lowered or "mft-changed" in lowered:
        return "changed"
    if "visited" in lowered:
        return "visited"
    if "download" in lowered:
        return "downloaded"
    if "created" in lowered:
        return "created"
    if "modified" in lowered:
        return "modified"
    if "access" in lowered:
        return "accessed"
    if "review" in lowered:
        return "reviewed"
    if "execut" in lowered or "prefetch" in lowered:
        return "executed"
    return "observed"


def _event_ticks(event: Mapping[str, object]) -> int | None:
    """UTC ticks deciding range and order: the assumed conversion of a wall clock, else the event's."""
    assumed = event.get("assumed_utc_ticks")
    return assumed if isinstance(assumed, int) else event_utc_ticks(event)


def _range_endpoint(events: Iterable[Mapping[str, object]]) -> str | None:
    # WHY: unresolved wall clocks sort after UTC events and cannot bound the exported time span.
    for event in events:
        if event.get("zone_status") == DATE_ONLY:
            continue
        if event.get("assumed_utc"):
            return str(event["assumed_utc"])
        if event_utc_ticks(event) is not None:
            return str(event["timestamp"])
    return None


def _range_sort_key(event: Mapping[str, object]) -> tuple[int, int, str, str, str]:
    candidates = event.get("assumed_utc_candidate_ticks")
    ticks = event.get("assumed_utc_ticks")
    if isinstance(candidates, list) and candidates:
        # A repeated hour sorts at its earlier candidate.
        ticks = min(candidates)
    if isinstance(ticks, int):
        base = event_sort_key(event)
        return (1, ticks, *base[2:])
    return event_sort_key(event)


def _end_ticks(end: str) -> int | None:
    """Last tick of the unit ``end`` is written to: a date covers that UTC day, ``T09:00`` that minute."""
    ticks = event_utc_ticks({"timestamp": end})
    unit = bound_unit(end)
    if ticks is None or unit <= dt.timedelta(microseconds=1):
        return ticks
    return ticks + int(unit.total_seconds()) * FILETIME_TICKS_PER_SECOND - 1


def _possible_ticks(event: Mapping[str, object], assumed_zone: tuple[dt.tzinfo, str] | None) -> tuple[int, int] | None:
    """Inclusive UTC bounds of a calendar day or a wall clock with no known offset."""
    timestamp = str(event["timestamp"])
    first = event_utc_ticks({"timestamp": timestamp})
    if first is None:
        return None
    day = event["zone_status"] == DATE_ONLY
    last = first + 86400 * FILETIME_TICKS_PER_SECOND - 1 if day else first
    if event["timezone"] not in LOCAL_TIMEZONE_LABELS:
        return first, last
    if day and assumed_zone is not None:
        # WHY: Local midnights can be 23 or 25 hours apart in UTC.
        try:
            midnight = dt.datetime.fromisoformat(timestamp).replace(tzinfo=assumed_zone[0])
            first = datetime_to_filetime(midnight)
            last = datetime_to_filetime(midnight + dt.timedelta(days=1)) - 1
        except (OverflowError, ValueError):
            return None
        return (first, last) if first <= last else None
    return first - _MAX_EAST_TICKS, last + _MAX_WEST_TICKS


def _assumed_zone(value: str | None) -> tuple[dt.tzinfo, str] | None:
    """``+09:00`` / ``UTC`` / IANA name -> ``(tzinfo, label)``; ``None`` when not given."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.upper() in ("UTC", "Z"):
        return dt.timezone.utc, "UTC"
    match = _OFFSET_RE.match(text)
    if match:
        sign, hours, minutes = match.group(1), int(match.group(2)), int(match.group(3))
        delta = dt.timedelta(hours=hours, minutes=minutes)
        if minutes > 59 or delta > dt.timedelta(hours=14):
            raise TimelineExportError("assume_local_timezone offset must be within -14:00..+14:00")
        label = f"{sign}{hours:02d}:{minutes:02d}"
        return dt.timezone(-delta if sign == "-" else delta, label), label
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(text), text
    except (ValueError, OSError, UnicodeDecodeError, LookupError) as exc:
        raise TimelineExportError(f"assume_local_timezone is not a UTC offset or a readable time zone name: {text!r}") from exc


def _assumed_utc_candidates(timestamp: str, zone: dt.tzinfo) -> list[int] | None:
    """UTC ticks a wall clock can be when read in ``zone`` (every fraction digit kept).

    Each candidate round-trips: converted back into ``zone`` it is the same wall
    clock. One candidate on an ordinary day, none in a daylight-saving gap (the
    wall clock never existed) and two in a repeated hour, earlier first.
    ``None`` when the timestamp is not a wall clock, or when its UTC instant is
    outside years 1-9999.
    """
    wall = event_timestamp_utc_ticks(timestamp)
    if wall[0] is None or wall[1] != "iso-no-offset-assumed-utc":
        return None
    seconds = wall[0] // FILETIME_TICKS_PER_SECOND
    local = dt.datetime(1601, 1, 1) + dt.timedelta(seconds=seconds)
    candidates: set[int] = set()
    for fold in (0, 1):
        offset = local.replace(tzinfo=zone, fold=fold).utcoffset()
        if offset is None:
            continue
        try:
            instant = local - offset
            back = instant.replace(tzinfo=dt.timezone.utc).astimezone(zone).replace(tzinfo=None)
        except OverflowError:
            return None
        if back == local:
            candidates.add(wall[0] - int(offset.total_seconds()) * FILETIME_TICKS_PER_SECOND)
    return sorted(candidates)


def count_by(events: list[Mapping[str, object]], field: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in events:
        key = str(event.get(field) or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return counts
