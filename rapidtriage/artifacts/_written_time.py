"""One reading of the time cells of app, vendor and cloud exports.

What the cell states is read first: an epoch number or a written UTC offset is an instant. A time without an
offset stays the wall clock the export wrote. Text whose meaning the export does not settle (day and month, the epoch of a number,
half of a day) is no time, and the caller keeps the cell itself.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Callable, Iterable, Mapping

from ..core.mail_decoding import invalid_time_offset, parse_mail_date
from ._shared import normalize_key, normalize_timestamp

ZONE_UNRECORDED = "zone-unrecorded"
ZONE_UNRESOLVED = "zone-name-unresolved"
DATE_ONLY_STATUS = "date-only"
ORDER_UNRECORDED = "day-month-order-unrecorded"
UNPARSED = "unparsed"

_MONTHS = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december")
_MERIDIEMS = {"am": 0, "a.m.": 0, "오전": 0, "pm": 12, "p.m.": 12, "오후": 12}
_MERIDIEM = "|".join(map(re.escape, _MERIDIEMS))
# WHY: KST and JST each name one offset. Any other name is used for several (CST: China and US Central, EST: Australia and US
# Eastern, PST: Philippines and US Pacific, IST, BST), so the timestamp keeps its wall clock. RFC 5322 4.3 settles the
# American names for the Date header of a mail only, which core.mail_decoding reads; an export cell is no such header.
_FIXED_ZONES = {"KST": 9, "JST": 9}
_WEEKDAY = r"(?:(?:mon|tue|wed|thu|fri|sat|sun)[a-z]*\.?,?\s+)?"
_NAME = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?"
_DATE = (
    r"(?:(?P<year>\d{4})(?:(?P<s1>[-/.])(?P<month>\d{1,2})(?P=s1)(?P<day>\d{1,2})"
    r"|\.\s+(?P<month_k>\d{1,2})\.\s+(?P<day_k>\d{1,2})\.?|년\s*(?P<month_h>\d{1,2})월\s*(?P<day_h>\d{1,2})일)(?:\s*\(?[월화수목금토일](?:요일)?\)?)?"
    r"|(?P<first>\d{1,2})(?P<s2>[-/.])(?P<other>\d{1,2})(?P=s2)(?P<last>\d{4})"
    rf"|{_WEEKDAY}(?P<name>{_NAME})\s+(?P<name_day>\d{{1,2}})(?:st|nd|rd|th)?,?\s+(?P<name_year>\d{{4}})"
    rf"|{_WEEKDAY}(?P<day_name>\d{{1,2}})(?P<s3>[-\s])(?P<name_after>{_NAME})(?P=s3)(?P<year_after>\d{{4}}))"
)
_CLOCK = (
    rf"(?:(?P<before>{_MERIDIEM})\s*)?(?P<hour>\d{{1,2}}):(?P<minute>\d{{2}})(?::(?P<second>\d{{2}})(?:[.,](?P<fraction>\d{{1,9}}))?)?"
    rf"(?:\s*(?P<after>{_MERIDIEM}))?"
)
_ZONE = (
    r"(?P<zone>\s*\(?\s*(?:UTC|GMT|UT|Z)\s*(?P<offset>[+-]\d{1,2}(?::?\d{2})?)?\s*\)?|\s*(?P<bare>[+-]\d{2}(?::?\d{2})?)(?:\s+(?-i:[A-Z]{2,5}))?"
    r"|\s+\(?(?P<zone_name>(?-i:[A-Z]{2,5}))\)?)(?:\s+\([^()]*\))?"
)
_WRITTEN = re.compile(rf"{_DATE}(?:,?\s+(?:at\s+)?|T){_CLOCK}(?:{_ZONE})?", re.IGNORECASE)
_CTIME = re.compile(rf"{_WEEKDAY}(?P<name>{_NAME})\s+(?P<name_day>\d{{1,2}})\s+{_CLOCK}(?:{_ZONE})?\s+(?P<name_year>\d{{4}})", re.IGNORECASE)
_DATE_CELL = re.compile(_DATE, re.IGNORECASE)
_CLOCK_CELL = re.compile(rf"{_CLOCK}(?:{_ZONE})?", re.IGNORECASE)
_MAIL = re.compile(r"(?:[a-z]{3,9},\s*)?\d{1,2}\s+[a-z]{3}\s+\d{2,4}\s+\d{1,2}:\d{2}(?::\d{2})?\s+[+-]\d{2}:?\d{2}(?:\s*\(.*\))?", re.IGNORECASE)
_MAX_OFFSET = dt.timedelta(hours=14)
# WHY: only a timestamp column shows the notation of its file; a message, title or thread name may be a date by chance.
_TIME_COLUMN = re.compile(
    r"(?!.*birth)(?:ts?|\w*(?:date|time|timestamp)(?:utc|local|gmt)?|(?:date|time)\w+|(?:last|sleep)?(?:created|modified|accessed|edited"
    r"|updated|deleted|sent|received|delivered|read|seen|viewed|visited|played|opened|installed|started|ended|start|end)(?:at|on)?)"
)


def is_clock_only(text: str) -> bool:
    return _CLOCK_CELL.fullmatch(text) is not None


def is_day_only(text: str) -> bool:
    return _DATE_CELL.fullmatch(text) is not None


def month_leads(cells: Iterable[object]) -> dict[str, bool]:
    """Per separator, whether the ``1/2/2024`` dates of these time cells start with the month; absent when none settles it."""
    orders: dict[str, set[bool]] = {}
    for cell in cells:
        text = cell.strip() if isinstance(cell, str) else ""
        match = _DATE_CELL.fullmatch(text) or _WRITTEN.fullmatch(text)
        if match and match["last"]:
            first, second = int(match["first"]), int(match["other"])
            if (first > 12) != (second > 12):
                orders.setdefault(match["s2"], set()).add(second > 12)
    return {separator: found.pop() for separator, found in orders.items() if len(found) == 1}


class DayMonthOrder:
    """Reads the time cells of one export file; the order of a ``1/2/2024`` date comes from the other time cells of the file."""

    def __init__(self, rows: Callable[[], Iterable[Mapping[str, object]]]) -> None:
        self._rows = rows
        self._leads: dict[str, bool] | None = None

    def _time_cells(self) -> Iterable[object]:
        known: dict[object, bool] = {}
        for row in self._rows():
            for key, value in row.items():
                if key not in known:
                    known[key] = _TIME_COLUMN.fullmatch(normalize_key(key)) is not None
                if known[key]:
                    yield value

    def read(self, text: str) -> tuple[str, str]:
        """:func:`read_time`; the file is searched once, and only when a cell leaves the order open."""
        found = read_time(text)
        if found[1] != ORDER_UNRECORDED:
            return found
        if self._leads is None:
            self._leads = month_leads(self._time_cells())
        return read_time(text, self._leads)


def _month(name: str) -> int:
    text = name.lower().rstrip(".")
    index = next(position for position, month in enumerate(_MONTHS, start=1) if month[:3] == text[:3])
    if text != "sept" and not _MONTHS[index - 1].startswith(text):
        raise ValueError(name)
    return index


def _date(fields: Mapping[str, str | None], leads: Mapping[str, bool]) -> dt.date | None:
    """The day; ``None`` when day and month are both possible either way round."""
    if fields.get("year"):
        month = fields["month"] or fields["month_k"] or fields["month_h"]
        day = fields["day"] or fields["day_k"] or fields["day_h"]
        return dt.date(int(fields["year"] or 0), int(month or 0), int(day or 0))
    if fields.get("name"):
        return dt.date(int(fields["name_year"] or 0), _month(fields["name"] or ""), int(fields["name_day"] or 0))
    if fields.get("name_after"):
        return dt.date(int(fields["year_after"] or 0), _month(fields["name_after"] or ""), int(fields["day_name"] or 0))
    first, second = int(fields["first"] or 0), int(fields["other"] or 0)
    if first > 12 or second > 12:
        month_first = second > 12
    elif first == second:
        month_first = True
    elif (fields["s2"] or "") in leads:
        month_first = leads[fields["s2"] or ""]
    else:
        return None
    month, day = (first, second) if month_first else (second, first)
    return dt.date(int(fields["last"] or 0), month, day)


def _offset(text: str) -> dt.timezone:
    digits = re.fullmatch(r"([+-])(\d{1,2}):?(\d{2})?", text)
    assert digits is not None
    span = dt.timedelta(hours=int(digits[2]), minutes=int(digits[3] or 0))
    if span > _MAX_OFFSET or int(digits[3] or 0) > 59:
        raise ValueError(text)
    return dt.timezone(-span if digits[1] == "-" else span)


def _zone(fields: Mapping[str, str | None]) -> dt.timezone | None:
    name = fields["zone_name"]
    if name is None:
        return _offset(fields["offset"] or fields["bare"] or "+0")
    hours = _FIXED_ZONES.get(name)
    return dt.timezone(dt.timedelta(hours=hours)) if hours is not None else None


def _written(text: str, leads: Mapping[str, bool]) -> tuple[str, str]:
    day_cell = _DATE_CELL.fullmatch(text)
    match = None if day_cell else _WRITTEN.fullmatch(text) or _CTIME.fullmatch(text)
    if day_cell:
        day = _date(day_cell.groupdict(), leads)
        return (day.isoformat(), DATE_ONLY_STATUS) if day else ("", ORDER_UNRECORDED)
    if match is None:
        moment = parse_mail_date(text) if _MAIL.fullmatch(text) else None
        return (moment.astimezone(dt.timezone.utc).isoformat(), "") if moment and moment.tzinfo else ("", UNPARSED)
    fields = match.groupdict()
    day = _date(fields, leads)
    if day is None:
        return "", ORDER_UNRECORDED
    hour, meridiem = int(match["hour"]), (match["before"] or match["after"] or "").lower()
    if meridiem:
        if not 1 <= hour <= 12 or (match["before"] and match["after"]):
            return "", UNPARSED
        hour = hour % 12 + _MERIDIEMS[meridiem]
    fraction = int((match["fraction"] or "")[:6].ljust(6, "0"))
    second = int(match["second"] or 0)
    if second == 60:
        # WHY: a leap second is a valid timestamp (RFC 5322 3.3, ISO 8601) that datetime cannot hold; mail headers read it as 59 too.
        second = 59
    moment = dt.datetime.combine(day, dt.time(hour, int(match["minute"]), second, fraction))
    if not match["zone"]:
        return moment.isoformat(), ZONE_UNRECORDED
    zone = _zone(fields)
    if zone is None:
        return moment.isoformat(), ZONE_UNRESOLVED
    return moment.replace(tzinfo=zone).astimezone(dt.timezone.utc).isoformat(), ""


def read_time(text: str, leads: Mapping[str, bool] | None = None) -> tuple[str, str]:
    """``(ISO text, status)`` of a time cell: status ``""`` for an instant, ``zone-unrecorded`` or ``zone-name-unresolved`` for a
    wall clock, ``date-only`` for a day; with empty text the status says why the cell is no time."""
    if re.fullmatch(r"[1-9]\d{8}(?:\.\d+)?", text):
        # WHY: format: nine digits are 1973 to 2001 as a Unix timestamp and 2004 to 2032 as Apple's seconds since 2001.
        return "", "epoch-unrecorded"
    if re.fullmatch(r"0+(?:\.0+)?", text):
        return "", "zero-is-unset"
    if re.fullmatch(r"(?:19|20)\d{6}(?:\d{4})?", text):
        # WHY: format: read as epoch milliseconds, a compact calendar timestamp would always be a day of 1976.
        clock = f" {text[8:10]}:{text[10:]}" if len(text) == 12 else ""
        text = f"{text[:4]}-{text[4:6]}-{text[6:8]}{clock}"
    try:
        if invalid_time_offset(text):
            return "", UNPARSED
        if not is_day_only(text):
            iso = normalize_timestamp(text)
            try:
                moment = dt.datetime.fromisoformat(iso)
            except ValueError:
                return _written(text, leads or {})
            return iso, "" if moment.tzinfo else ZONE_UNRECORDED
        return _written(text, leads or {})
    except (OverflowError, ValueError):
        return "", UNPARSED
