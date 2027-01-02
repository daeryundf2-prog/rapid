"""Timestamp normalization, time basis and event order."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping

from ..filetime import (
    LOCAL_TIMEZONE_LABELS,
    MIN_PLAUSIBLE,
    UNDECLARED_WALL_CLOCK_TIMEZONE,
    WALL_CLOCK_MAX_EAST,
    WALL_CLOCK_MAX_WEST,
    datetime_to_filetime,
    event_timestamp_utc_ticks,
    filetime_to_iso_7,
    is_date_only,
    parse_iso_utc,
)
from .stats import TimelineStats

DATE_ONLY_NOTE = " (날짜만 기록됨)"
_OFFSET_LABEL_RE = re.compile(r"^[+-]\d{2}:?\d{2}$")
_NON_ISO_FORMATS = ("%m/%d/%Y %H:%M:%S", "%Y:%m:%d %H:%M:%S", "%Y:%m:%d %H:%M:%SZ", "%Y-%m-%d %H:%M:%S")
DOS_ZERO_SENTINEL = dt.datetime(1980, 1, 1, tzinfo=dt.timezone.utc)


def _instant_key(value: object) -> str:
    """Same instant, same key: integer UTC 100 ns ticks, so ``Z``/``+00:00`` and
    fraction lengths agree while times one tick apart stay two events."""
    ticks = event_timestamp_utc_ticks(value)[0]
    if ticks is not None:
        return str(ticks)
    parsed = parse_iso_utc(value)
    return parsed.isoformat() if parsed is not None else str(value)


def _time_basis(timezone: object, *, date_only: bool) -> str:
    """Basis a normalized event time is measured on: its own label for an
    offset-free local wall clock, else ``UTC`` (an instant with a known offset)."""
    label = str(timezone or "UTC")
    basis = label if label in LOCAL_TIMEZONE_LABELS else "UTC"
    return basis + " date" if date_only else basis


def _second_key(value: object) -> str:
    """UTC second of a time (``YYYY-MM-DDTHH:MM:SS``) for inventory grouping."""
    parsed = parse_iso_utc(value)
    return parsed.isoformat()[:19] if parsed is not None else str(value)[:19]


# --- timestamp normalization ----------------------------------------------


def parse_event_timestamp(value: object) -> dt.datetime | None:
    """ISO (``Z``/offset/naive = UTC) or the few non-ISO artifact formats."""
    parsed = parse_iso_utc(value)
    if parsed is not None:
        return parsed
    if not isinstance(value, str):
        return None
    text = value.strip()
    for pattern in _NON_ISO_FORMATS:
        try:
            moment = dt.datetime.strptime(text, pattern)
        except ValueError:
            continue
        return moment.replace(tzinfo=dt.timezone.utc)
    return None


def normalize_event_time(
    value: object,
    *,
    stats: TimelineStats | None,
    event_type: str,
    field_path: str,
    timezone: str = "UTC",
) -> tuple[str, str, str] | None:
    """``(text, timezone, source_timezone)`` for an evidence time, or ``None``.

    * A calendar day keeps its own date and offset.
    * UTC/offset instants are stored as UTC ISO (``+00:00``). A value that
      carries its own offset is UTC once converted: it is labelled ``UTC``
      with the original label in ``source_timezone`` (EXIF ``+09:00``).
    * A naive value labelled with an offset (``+09:00``) is converted with it.
    * ``local-unknown`` (and ``exif-local``) naive values keep the wall-clock
      text without an offset: appending ``+00:00`` would claim UTC.
    * An undeclared zone (``""``) with no offset in the text is such a wall
      clock too (``local-unknown``): only a declared ``UTC`` makes naive text UTC.

    Range: before 1980-01-01, the DOS-zero sentinel 1980-01-01T00:00:00 and
    after reference + 1 day are excluded and counted. A wall clock is excluded
    only when no UTC offset (-12:00..+14:00) puts it inside that range.
    """
    if value in (None, "", 0):
        return None
    parsed = parse_event_timestamp(value)
    if parsed is None:
        if stats is not None:
            stats.unparseable[field_path] += 1
        return None
    text = str(value).strip() if isinstance(value, str) else ""
    has_offset = bool(text) and _has_explicit_offset(text)
    tz_label = str(timezone or "")
    if not tz_label:
        tz_label = "UTC" if has_offset or not text else UNDECLARED_WALL_CLOCK_TIMEZONE
    source_timezone = ""
    local = tz_label in LOCAL_TIMEZONE_LABELS and not has_offset and bool(text)
    applied_offset: dt.timedelta | None = None
    calendar_zone = None
    if not local and _OFFSET_LABEL_RE.match(tz_label):
        source_timezone = tz_label
        if not has_offset and text:
            applied_offset = _parse_offset_label(tz_label)
            if applied_offset is None:
                local = True
            else:
                try:
                    zone = dt.timezone(applied_offset)
                    if is_date_only(text):
                        calendar_zone = zone
                    parsed = parsed.replace(tzinfo=zone).astimezone(dt.timezone.utc)
                except OverflowError:
                    if stats is not None:
                        stats.unparseable[field_path] += 1
                    return None
        tz_label = UNDECLARED_WALL_CLOCK_TIMEZONE if local else "UTC"
        if stats is not None and calendar_zone is None:
            stats.timezone_relabelled += 1
    elif tz_label in LOCAL_TIMEZONE_LABELS and has_offset:
        source_timezone = tz_label
        tz_label = "UTC"
    if stats is not None:
        reason = ""
        low, high = MIN_PLAUSIBLE, stats.max_plausible()
        if local:
            # WHY: an offset-free wall clock is some UTC instant within -12:00..+14:00 of its digits; reading the
            # digits as UTC would exclude a plausible timestamp, so the bounds widen by the zone span instead.
            low, high = low - WALL_CLOCK_MAX_WEST, high + WALL_CLOCK_MAX_EAST
        if parsed < low:
            reason = "before-1980"
        elif parsed == DOS_ZERO_SENTINEL:
            reason = "dos-zero-sentinel"
        elif parsed > high:
            reason = f"after-{stats.reference_basis}-plus-1d"
        if reason:
            stats.out_of_range[reason] += 1
            stats.out_of_range_by_type[event_type] += 1
            if len(stats.out_of_range_samples) < 20:
                stats.out_of_range_samples.append({"event_type": event_type, "field": field_path, "value": str(value)})
            return None
    if calendar_zone is not None:
        # Keep the recorded calendar date. Its midnight is only the start of a range.
        return parsed.astimezone(calendar_zone).isoformat(), source_timezone, source_timezone
    # UTC text already carries the original fraction, including its seventh digit.
    if not local and text and _is_utc_iso_text(text) and not source_timezone:
        return (text.replace("Z", "+00:00") if text.endswith("Z") else text), tz_label, source_timezone
    # Sub-microsecond digits (100 ns ticks) that ``isoformat`` would drop are converted in ticks.
    ticks = event_timestamp_utc_ticks(text)[0] if text else None
    exact = None
    if ticks is not None and ticks % 10:
        if applied_offset is not None:
            ticks -= int(applied_offset.total_seconds()) * 10_000_000
        exact = filetime_to_iso_7(ticks)
    if local:
        return (exact[:-1] if exact else parsed.replace(tzinfo=None).isoformat()), tz_label, source_timezone
    return (f"{exact[:-1]}+00:00" if exact else parsed.isoformat()), tz_label, source_timezone


_EXPLICIT_OFFSET_RE = re.compile(r"(?:[Zz]|[+-]\d{2}(?::?\d{2})?)$")


def _has_explicit_offset(text: str) -> bool:
    # Start after the date so its final -DD cannot be an hour offset.
    return _EXPLICIT_OFFSET_RE.search(text, 10) is not None


def _parse_offset_label(label: str) -> dt.timedelta | None:
    sign = -1 if label.startswith("-") else 1
    digits = label[1:].replace(":", "")
    hours, minutes = int(digits[:2]), int(digits[2:])
    if hours >= 24 or minutes >= 60:
        return None
    return sign * dt.timedelta(hours=hours, minutes=minutes)


def _is_utc_iso_text(text: str) -> bool:
    return len(text) >= 19 and text[4] == "-" and text[10] == "T" and (text.endswith("+00:00") or text.endswith("Z"))


def _is_wall_clock(event: Mapping[str, object]) -> bool:
    return not _has_explicit_offset(str(event.get("timestamp") or ""))


def _is_zone_undetermined(event: Mapping[str, object]) -> bool:
    """An offset-free wall clock whose zone the evidence does not establish."""
    return str(event.get("timezone") or "") in LOCAL_TIMEZONE_LABELS and _is_wall_clock(event)


def _text_ticks(value: object) -> int | None:
    ticks = event_timestamp_utc_ticks(value)[0]
    if ticks is None:
        parsed = parse_iso_utc(value)
        ticks = datetime_to_filetime(parsed) if parsed is not None else None
    return ticks


def has_day_precision(event: Mapping[str, object]) -> bool:
    details = event.get("details")
    return isinstance(details, Mapping) and details.get("time_precision") == "date"


def event_utc_ticks(event: Mapping[str, object]) -> int | None:
    """UTC 100 ns ticks of a timeline event: ``details.timestamp_utc_ticks``,
    else its timestamp text (offset-free text labelled UTC is read as UTC).
    ``None`` for an undetermined wall clock or a recorded day without an instant."""
    if _is_zone_undetermined(event) or has_day_precision(event):
        return None
    details = event.get("details")
    stored = details.get("timestamp_utc_ticks") if isinstance(details, Mapping) else None
    if isinstance(stored, (str, int)) and not isinstance(stored, bool) and str(stored).isdigit():
        return int(stored)
    return _text_ticks(event.get("timestamp"))


def event_sort_key(event: Mapping[str, object]) -> tuple[int, int, str, str, str]:
    """UTC instants by integer ticks (100 ns), then wall clocks of undetermined
    zone by their own wall-clock ticks: no UTC offset is assumed to interleave
    them (the console's server sort groups them the same way). Events without
    a time sort first."""
    group = 1
    ticks = event_utc_ticks(event)
    if ticks is None and _is_zone_undetermined(event):
        group, ticks = 2, _text_ticks(event.get("timestamp"))
    elif ticks is None and has_day_precision(event):
        ticks = _text_ticks(event.get("timestamp"))
    return (
        0 if ticks is None else group,
        ticks or 0,
        str(event.get("timestamp", "")),
        str(event.get("source", "")),
        str(event.get("path", "")),
    )
