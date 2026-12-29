"""The evidence time zone of an index: a fixed offset, or an IANA zone whose daylight saving is applied per time."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping

from .textutil import EPOCH, Zone, as_zone, epoch_ms, parse_offset

FIRST_YEAR, LAST_YEAR = 1900, 2100


def named_zone(name: str) -> dt.tzinfo | None:
    """The IANA zone ``name``; ``None`` when this computer does not know it."""
    from zoneinfo import ZoneInfo

    try:
        return ZoneInfo(name)
    except (ValueError, OSError, LookupError):
        return None


def daylight_zone_name(key_name: object) -> str:
    """IANA name of a Windows ``TimeZoneKeyName`` that observes daylight saving; empty when it does not,
    when the name is not known here or when this computer has no zone database."""
    from ...artifacts.email_pst.constants import WINDOWS_TZ_NAMES

    name = WINDOWS_TZ_NAMES.get(str(key_name or "").strip(), "")
    zone = named_zone(name) if name else None
    if zone is None:
        return ""
    winter, summer = (dt.datetime(2024, month, 1, tzinfo=zone).utcoffset() for month in (1, 7))
    return name if winter != summer else ""


def index_zone(meta: Mapping[str, object]) -> dt.tzinfo:
    """The zone the index was built with; UTC when the evidence reported none."""
    name = str(meta.get("tz_name") or "")
    return (named_zone(name) if name else None) or as_zone(parse_offset(meta.get("tz")))


def offset_seconds(zone: Zone, millis: int) -> int:
    try:
        offset = (EPOCH + dt.timedelta(milliseconds=millis)).astimezone(as_zone(zone)).utcoffset()
    except OverflowError:
        offset = None
    return int(offset.total_seconds()) if offset is not None else 0


def _change(zone: Zone, low: int, high: int) -> int:
    """First millisecond after ``low`` with the offset ``high`` has (one change lies between them)."""
    target = offset_seconds(zone, high)
    while high - low > 1:
        middle = (low + high) // 2
        if offset_seconds(zone, middle) == target:
            high = middle
        else:
            low = middle
    return high


def offset_sql(zone: Zone, column: str, low: int | None, high: int | None) -> str:
    """SQL of the UTC offset in seconds at ``column`` (epoch ms) for times between ``low`` and ``high``."""
    if low is None or high is None or isinstance(as_zone(zone), dt.timezone):
        return str(offset_seconds(zone, low or 0))
    start = max(low, epoch_ms(dt.datetime(FIRST_YEAR, 1, 1, tzinfo=dt.timezone.utc)))
    end = min(high, epoch_ms(dt.datetime(LAST_YEAR, 1, 1, tzinfo=dt.timezone.utc)))
    step = 14 * 86_400_000
    current = offset_seconds(zone, start)
    branches = []
    while start < end:
        following = min(start + step, end)
        if offset_seconds(zone, following) != current:
            change = _change(zone, start, following)
            branches.append(f"WHEN {column} < {change} THEN {current}")
            current = offset_seconds(zone, following)
        start = following
    return f"(CASE {' '.join(branches)} ELSE {current} END)" if branches else str(current)


def local_ms(zone: Zone, millis: int) -> int:
    """The wall clock of an instant, as milliseconds since 1970-01-01T00:00 on that clock."""
    return millis + offset_seconds(zone, millis) * 1000


def wall_iso(zone: Zone, wall: int) -> str:
    """ISO text of the wall clock ``wall`` (:func:`local_ms`) with the offset in force then."""
    moment = (EPOCH + dt.timedelta(milliseconds=wall)).replace(tzinfo=as_zone(zone))
    return moment.isoformat(timespec="milliseconds")
