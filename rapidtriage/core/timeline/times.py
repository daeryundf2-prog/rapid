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
    parse_iso_utc,
)
from .stats import TimelineStats

DATE_ONLY_NOTE = " (날짜만 기록됨)"
_OFFSET_LABEL_RE = re.compile(r"^[+-]\d{2}:?\d{2}$")
_NON_ISO_FORMATS = ("%Y:%m:%d %H:%M:%S", "%Y:%m:%d %H:%M:%SZ", "%Y-%m-%d %H:%M:%S")
_SLASH_FORMATS = ("%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S")
DOS_ZERO_SENTINEL = dt.datetime(1980, 1, 1, tzinfo=dt.timezone.utc)


def _instant_key(value: object) -> str:
    """Same instant, same key: integer UTC 100 ns ticks, so ``Z``/``+00:00`` and
    fraction lengths agree while times one tick apart stay two events."""
    ticks = event_timestamp_utc_ticks(value)[0]
    if ticks is not None:
        return str(ticks)
    parsed = parse_iso_utc(value)
    return parsed.isoformat() if parsed is not None else str(value)


def _time_basis(timezone: object) -> str:
    """Basis a normalized event time is measured on: its own label for an
    offset-free local wall clock, else ``UTC`` (an instant with a known offset)."""
    label = str(timezone or "UTC")
    return label if label in LOCAL_TIMEZONE_LABELS else "UTC"


def _second_key(value: object) -> str:
    """UTC second of a time (``YYYY-MM-DDTHH:MM:SS``) for inventory grouping."""
    parsed = parse_iso_utc(value)
    return parsed.isoformat()[:19] if parsed is not None else str(value)[:19]


# --- timestamp normalization ----------------------------------------------


def parse_event_timestamp(value: object, *, month_first: bool = False) -> dt.datetime | None:
    """ISO (``Z``/offset/naive = UTC) or the few non-ISO artifact formats.

    ``month_first``: the source writes ``MM/DD/YYYY``. Without it a slash date is read only when its
    digits leave one order possible.
    """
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
    # WHY: evidence time: 03/05/2024 is 5 March or 3 May; an export of another tool does not say which it writes.
    readings: set[dt.datetime] = set()
    for pattern in _SLASH_FORMATS[:1] if month_first else _SLASH_FORMATS:
        try:
            readings.add(dt.datetime.strptime(text, pattern))
        except ValueError:
            continue
    return readings.pop().replace(tzinfo=dt.timezone.utc) if len(readings) == 1 else None


def normalize_event_time(
    value: object,
    *,
    stats: TimelineStats | None,
    event_type: str,
    field_path: str,
    timezone: str = "UTC",
    month_first: bool = False,
) -> tuple[str, str, str] | None:
    """``(text, timezone, source_timezone)`` for an evidence time, or ``None``.

    * UTC/offset values are stored as UTC ISO (``+00:00``). A value that
      carries its own offset is UTC once converted: it is labelled ``UTC``
      with the original label in ``source_timezone`` (EXIF ``+09:00``).
    * A naive value labelled with an offset (``+09:00``) is converted with it.
    * ``local-unknown`` (and ``exif-local``) naive values keep the wall-clock
      text without an offset: appending ``+00:00`` would claim UTC.
    * An undeclared zone (``""``) with no offset in the text is such a wall
      clock too (``local-unknown``): only a declared ``UTC`` makes naive text UTC.
    * A slash date (``05/25/2024 10:00:00``) is not the UTC notation a field is declared
      with, so it is such a wall clock also under ``UTC``.

    Range: before 1980-01-01, the DOS-zero sentinel 1980-01-01T00:00:00 and
    after reference + 1 day are excluded and counted. A wall clock is excluded
    only when no UTC offset (-12:00..+14:00) puts it inside that range.
    """
    if value in (None, "", 0):
        return None
    parsed = parse_event_timestamp(value, month_first=month_first)
    if parsed is None:
        if stats is not None:
            stats.unparseable[field_path] += 1
        return None
    text = str(value).strip() if isinstance(value, str) else ""
    has_offset = bool(text) and _has_explicit_offset(text)
    tz_label = str(timezone or "")
    if not tz_label or (tz_label == "UTC" and "/" in text):
        tz_label = "UTC" if has_offset or not text else UNDECLARED_WALL_CLOCK_TIMEZONE
    source_timezone = ""
    local = tz_label in LOCAL_TIMEZONE_LABELS and not has_offset and bool(text)
    applied_offset: dt.timedelta | None = None
    if not local and _OFFSET_LABEL_RE.match(tz_label):
        if not has_offset and text:
            applied_offset = _parse_offset_label(tz_label)
            try:
                parsed = parsed.replace(tzinfo=dt.timezone(applied_offset)).astimezone(dt.timezone.utc)
            except OverflowError:
                if stats is not None:
                    stats.unparseable[field_path] += 1
                return None
        source_timezone = tz_label
        tz_label = "UTC"
        if stats is not None:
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


_EXPLICIT_OFFSET_RE = re.compile(r"\d(?:\s*[Zz]|\s*[+-]\d{2}(?::?\d{2})?)$")


def _has_explicit_offset(text: str) -> bool:
    return text[10:11] in ("T", " ") and bool(_EXPLICIT_OFFSET_RE.search(text, 11))


def _parse_offset_label(label: str) -> dt.timedelta:
    sign = -1 if label.startswith("-") else 1
    digits = label[1:].replace(":", "")
    return sign * dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))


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


def event_utc_ticks(event: Mapping[str, object]) -> int | None:
    """UTC 100 ns ticks of a timeline event: ``details.timestamp_utc_ticks``,
    else its timestamp text (offset-free text labelled UTC is read as UTC).
    ``None`` for a wall clock of undetermined zone: it has no UTC instant."""
    if _is_zone_undetermined(event):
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
    details = event.get("details")
    timestamp = str(event.get("timestamp", ""))
    if isinstance(details, Mapping) and details.get("time_precision") == "date":
        # WHY: evidence time: A recorded day comes before the times of that day, also before its midnight.
        timestamp = timestamp[:10]
    ticks = event_utc_ticks(event)
    if ticks is None and _is_zone_undetermined(event):
        group, ticks = 2, _text_ticks(event.get("timestamp"))
    return (
        0 if ticks is None else group,
        ticks or 0,
        timestamp,
        str(event.get("source", "")),
        str(event.get("path", "")),
    )


def timestamp_to_epoch(value: str) -> float:
    if not value:
        return float("-inf")
    parsed = parse_iso_utc(value)
    if parsed is None:
        return float("-inf")
    return (parsed - dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)).total_seconds()
