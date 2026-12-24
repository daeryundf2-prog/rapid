"""Time cells of a vendor export: what the cell states, and what it leaves open.

A time with a written offset is an instant. A time without one stays the wall clock the export wrote, marked
``local-unknown``. Text whose meaning the export does not settle (day and month, the epoch of a number) is no time.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .._shared import normalize_timestamp, optional_text
from .constants import TIMESTAMP_KEYS
from .helpers import csv_message_timestamp, first_value

_MERIDIEMS = {"am": 0, "a.m.": 0, "오전": 0, "pm": 12, "p.m.": 12, "오후": 12}
_MERIDIEM = "|".join(map(re.escape, _MERIDIEMS))
_ZONE = r"\s*\(?\s*(?:UTC|GMT)\s*(?P<offset>[+-]\d{1,2}(?::?\d{2})?)?\s*\)?"
_CLOCK = (
    rf"(?:(?P<before>{_MERIDIEM})\s*)?(?P<hour>\d{{1,2}}):(?P<minute>\d{{2}})(?::(?P<second>\d{{2}})(?:[.,](?P<fraction>\d{{1,9}}))?)?"
    rf"(?:\s*(?P<after>{_MERIDIEM}))?"
)
_DATE = r"(?:(?P<year>\d{4})[-/.](?P<month>\d{1,2})[-/.](?P<day>\d{1,2})|(?P<first>\d{1,2})[/.](?P<second_part>\d{1,2})[/.](?P<last>\d{4}))"
WRITTEN_TIME = re.compile(rf"{_DATE}(?:,?\s+|T){_CLOCK}(?P<zone>{_ZONE})?", re.IGNORECASE)
CLOCK_ONLY = re.compile(rf"{_CLOCK}(?:{_ZONE})?", re.IGNORECASE)
DATE_ONLY = re.compile(_DATE)
# WHY: export format: a Telegram file has the exact UTC timestamp beside the local one; a report may split date and clock.
EXACT_KEYS = ("dateunixtime", "timestampunixtime")
SPLIT_KEYS = (("timestampdate", "timestamptime"), ("date", "time"), ("startdate", "starttime"))


def month_first(rows: Iterable[Mapping[str, object]]) -> bool | None:
    """Whether the ``1/2/2024`` dates of one export file start with the month; None when no date in it settles that."""
    orders = set()
    for row in rows:
        for value in row.values():
            match = DATE_ONLY.match(value) if isinstance(value, str) else None
            if match and match["last"]:
                first, second = int(match["first"]), int(match["second_part"])
                if (first > 12) != (second > 12):
                    orders.add(second > 12)
    return orders.pop() if len(orders) == 1 else None


def _date(match: re.Match[str], month_leads: bool | None) -> dt.date | None:
    if match["year"]:
        return dt.date(int(match["year"]), int(match["month"]), int(match["day"]))
    first, second = int(match["first"]), int(match["second_part"])
    if first > 12 or second > 12:
        month_leads = second > 12
    elif first == second:
        month_leads = True
    if month_leads is None:
        return None
    month, day = (first, second) if month_leads else (second, first)
    return dt.date(int(match["last"]), month, day)


def _offset(text: str | None) -> dt.timezone:
    digits = re.fullmatch(r"([+-])(\d{1,2}):?(\d{2})?", text or "+0")
    assert digits is not None
    span = dt.timedelta(hours=int(digits[2]), minutes=int(digits[3] or 0))
    return dt.timezone(-span if digits[1] == "-" else span)


def written_time(text: str, month_leads: bool | None = None) -> tuple[str, str]:
    """``(ISO time, "")`` of a time written out in a report, else ``("", why it is none)``."""
    match = WRITTEN_TIME.fullmatch(text)
    day_only = None if match else DATE_ONLY.fullmatch(text)
    try:
        if day_only:
            day = _date(day_only, month_leads)
            return (day.isoformat(), "") if day else ("", "day-month-order-unrecorded")
        if match is None:
            return "", "unparsed"
        day = _date(match, month_leads)
        if day is None:
            return "", "day-month-order-unrecorded"
        hour, meridiem = int(match["hour"]), (match["before"] or match["after"] or "").lower()
        if meridiem:
            if not 1 <= hour <= 12:
                return "", "unparsed"
            hour = hour % 12 + _MERIDIEMS[meridiem]
        fraction = int((match["fraction"] or "")[:6].ljust(6, "0"))
        zone = _offset(match["offset"]) if match["zone"] else None
        moment = dt.datetime.combine(day, dt.time(hour, int(match["minute"]), int(match["second"] or 0), fraction), zone)
        return (moment.astimezone(dt.timezone.utc) if zone else moment).isoformat(), ""
    except (OverflowError, ValueError):
        return "", "unparsed"


class ExportTimes:
    """Reads the time cells of the rows of one export file."""

    def __init__(self, path: Path, rows: Sequence[Mapping[str, object]] = ()) -> None:
        self._csv = path.suffix.lower() == ".csv"
        self._rows = rows
        self._month_first: bool | None = None
        self._order_read = False

    @property
    def _month_leads(self) -> bool | None:
        if not self._order_read:
            self._month_first, self._order_read = month_first(self._rows), True
        return self._month_first

    def cell(self, value: object) -> dict[str, str]:
        """``timestamp`` with ``timestamp_raw``, and ``timestamp_status`` / ``timestamp_timezone`` for what is open."""
        raw = optional_text(value).strip()
        if not raw:
            return {"timestamp": ""}
        if re.fullmatch(r"[1-9]\d{8}(?:\.\d+)?", raw):
            # WHY: format: nine digits are 1973 to 2001 as a Unix timestamp and 2004 to 2032 as Apple's seconds since 2001.
            return {"timestamp": "", "timestamp_raw": raw, "timestamp_status": "epoch-unrecorded"}
        if re.fullmatch(r"0+(?:\.0+)?", raw):
            return {"timestamp": "", "timestamp_raw": raw, "timestamp_status": "zero-is-unset"}
        if re.fullmatch(r"(?:19|20)\d{6}", raw):
            fields = self.cell(f"{raw[:4]}-{raw[4:6]}-{raw[6:]}")
            return {**fields, "timestamp_raw": raw}
        fields = {} if DATE_ONLY.fullmatch(raw) else csv_message_timestamp(raw) if self._csv else {"timestamp": normalize_timestamp(raw)}
        fields.setdefault("timestamp_raw", raw)
        if "timestamp_status" in fields:
            return fields
        try:
            moment = dt.datetime.fromisoformat(fields["timestamp"])
        except (KeyError, ValueError):
            text, status = written_time(raw)
            if status == "day-month-order-unrecorded":
                text, status = written_time(raw, self._month_leads)
            if status:
                return {**fields, "timestamp": "", "timestamp_status": status}
            fields["timestamp"] = text
            if len(text) == 10:
                return {**fields, "timestamp_timezone": UNDECLARED_WALL_CLOCK_TIMEZONE, "timestamp_status": "date-only"}
            moment = dt.datetime.fromisoformat(text)
        if moment.tzinfo is None:
            fields["timestamp_timezone"] = UNDECLARED_WALL_CLOCK_TIMEZONE
            fields["timestamp_status"] = "zone-unrecorded"
        return fields

    def row(self, row: Mapping[str, object], extra_keys: tuple[str, ...] = ()) -> dict[str, str]:
        """The time of a row; its date and clock are joined when the export has them in two columns."""
        if not first_value(row, EXACT_KEYS):
            for date_key, clock_key in SPLIT_KEYS:
                date, clock = (optional_text(row.get(key)).strip() for key in (date_key, clock_key))
                if CLOCK_ONLY.fullmatch(clock) and DATE_ONLY.fullmatch(date):
                    return self.cell(f"{date} {clock}")
        return self.cell(first_value(row, (*EXACT_KEYS, *TIMESTAMP_KEYS, "timestamptime", "timestampdate", *extra_keys)))

    def named(self, name: str, value: object) -> dict[str, str]:
        """:meth:`cell` for another column: ``name``, and ``name_raw`` / ``name_timezone`` for what is open."""
        fields = self.cell(value)
        named = {name: fields["timestamp"]}
        if "timestamp_status" in fields:
            named[f"{name}_raw"] = fields["timestamp_raw"]
        if "timestamp_timezone" in fields:
            named[f"{name}_timezone"] = fields["timestamp_timezone"]
        return named
