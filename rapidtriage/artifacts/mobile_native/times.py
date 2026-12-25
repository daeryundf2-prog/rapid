"""Time cells of phone databases, with the epoch and unit they were read in."""

from __future__ import annotations

import datetime as dt
from typing import NamedTuple

from ...core.filetime import iso_utc, unix_to_datetime

APPLE_EPOCH_OFFSET = 978_307_200
_EARLIEST = dt.datetime(1990, 1, 1, tzinfo=dt.timezone.utc)
_LATEST = dt.datetime(2100, 1, 1, tzinfo=dt.timezone.utc)


class TimeCell(NamedTuple):
    """``iso`` is empty for a cell that holds no time; ``status`` says why when the cell is not simply unset."""

    iso: str = ""
    encoding: str = ""
    raw: object = None
    status: str = ""


def _number(value: object) -> int | float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return value
    text = str(value).strip()
    try:
        return int(text)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return None


def _cell(value: object, number: float | None, unit: str, encoding: str, offset: int = 0) -> TimeCell:
    if number is None:
        return TimeCell(raw=value, status="unreadable")
    scale = {"s": 1, "ms": 1_000, "us": 1_000_000, "ns": 1_000_000_000}[unit]
    moment = unix_to_datetime(number + offset * scale, unit=unit)
    if moment is None or not _EARLIEST <= moment < _LATEST:
        return TimeCell(encoding=encoding, raw=value, status="out-of-range")
    return TimeCell(iso_utc(moment), encoding, value)


def unix_time(value: object, unit: str = "ms") -> TimeCell:
    """Unix time stored in ``unit``; a seconds column that holds milliseconds is read by its size."""
    if value in (None, "", 0, "0", -1, "-1"):
        return TimeCell()
    number = _number(value)
    if unit == "s" and number is not None and abs(number) >= 100_000_000_000:
        unit = "ms"
    return _cell(value, number, unit, f"unix-{unit}")


def apple_time(value: object) -> TimeCell:
    """Seconds since 2001 (Core Data, iOS 10 and earlier ``sms.db``) or nanoseconds since 2001 (iOS 11 and later)."""
    if value in (None, "", 0, "0"):
        return TimeCell()
    number = _number(value)
    unit = "ns" if number is not None and abs(number) >= 100_000_000_000 else "s"
    return _cell(value, number, unit, f"apple-2001-{unit}", APPLE_EPOCH_OFFSET)


def plist_time(value: object) -> TimeCell:
    """A property list date, which is always UTC."""
    if not isinstance(value, dt.datetime):
        return TimeCell()
    moment = value.replace(tzinfo=dt.timezone.utc) if value.tzinfo is None else value
    if not _EARLIEST <= moment < _LATEST:
        return TimeCell(encoding="plist-date", raw=str(value), status="out-of-range")
    return TimeCell(iso_utc(moment), "plist-date", str(value))
