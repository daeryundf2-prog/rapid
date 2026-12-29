"""How a report writes a time: Korean standard time first, UTC beside it, a wall clock as it was recorded."""

from __future__ import annotations

import datetime as dt
import re
from email.utils import parsedate_to_datetime

from .filetime import LOCAL_TIMEZONE_LABELS, is_date_only, parse_iso_utc
from .report_markdown import markdown_text

KST = dt.timezone(dt.timedelta(hours=9))
UNKNOWN_TIME = "시각 기록 없음"
_WALL_CLOCK_NOTE = "증거에 적힌 현지 시각, 시간대 미확정"
_DATE_NOTE = "날짜만 기록됨"
_OFFSET = re.compile(r"(?:[Zz]|[+-]\d{2}:?\d{2}(?::?\d{2})?)$")
_OFFSET_LABEL = re.compile(r"[+-]\d{2}:\d{2}")
_CLOCK = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")

_MAIL_DATE = re.compile(r"(?:[A-Z][a-z]{2}, *)?\d{1,2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}")
"""The date of a mail header (RFC 5322)."""


def _mail_instant(text: str) -> dt.datetime | None:
    try:
        moment = parsedate_to_datetime(text)
        if f" {moment.year:04} " not in text:
            # WHY: format: the parser moves a year before 1900 into the present, and the header does not say that.
            return None
        return moment.astimezone(dt.timezone.utc) if moment.tzinfo else None
    except (ValueError, OverflowError):
        # WHY: evidence: the sender writes this date, and one at the end of the calendar has no time in another zone.
        return None


def instant(value: object, zone: object = None) -> dt.datetime | None:
    """``value`` as an instant; ``None`` when its offset is unknown or it is no time.

    An offset written in the value is what the evidence states of it; ``zone``, the label of the row, is read only without one."""
    text = str(value or "").strip()
    if _MAIL_DATE.match(text):
        return _mail_instant(text)
    if not _CLOCK.match(text):
        return None
    if not _OFFSET.search(text):
        label = str(zone or "").strip()
        if _OFFSET_LABEL.fullmatch(label):
            text += label
        elif label.upper() != "UTC":
            return None
    return parse_iso_utc(text)


def _named_zone(zone: object) -> str:
    """The zone the row names although it gives no offset; empty when the evidence leaves it open."""
    label = str(zone or "").strip()
    return "" if label in LOCAL_TIMEZONE_LABELS else label


def time_lines(value: object, zone: object = None) -> list[str]:
    """``2020-11-16 20:33:50 (KST, UTC+09:00)`` and its UTC line, or one line of a day or of a time without a known offset."""
    text = str(value or "").strip()
    if not text:
        return []
    if is_date_only(text):
        return [f"{text} ({_DATE_NOTE})"]
    moment = instant(text, zone)
    if moment is None:
        named = _named_zone(zone)
        note = f"증거에 적힌 시각, 시간대 표기 {named}" if named else _WALL_CLOCK_NOTE
        return [f"{text.replace('T', ' ')} ({note})" if _CLOCK.match(text) else text]
    try:
        local = moment.astimezone(KST)
    except OverflowError:
        return [text]
    return [f"{local:%Y-%m-%d %H:%M:%S} (KST, UTC+09:00)", f"{moment:%Y-%m-%d %H:%M:%S} (UTC)"]


def time_cell(value: object, zone: object = None) -> str:
    """:func:`time_lines` as one line of a table cell."""
    return " / ".join(markdown_text(line) for line in time_lines(value, zone))


def short_time(value: object, zone: object = None, *, with_zone: bool = False) -> str:
    """One line for a list. Include KST unless the column header names the zone."""
    moment = instant(value, zone)
    if moment is None:
        text = str(value or "").strip()
        if _CLOCK.match(text):
            return f"{text.replace('T', ' ')} ({_named_zone(zone) or '시간대 미확정'})"
        return (time_lines(value, zone) or ["-"])[0]
    try:
        return f"{moment.astimezone(KST):%Y-%m-%d %H:%M:%S}" + (" KST" if with_zone else "")
    except OverflowError:
        return str(value)


def korean_date(value: object) -> str:
    """``2026년 12월 23일`` in Korean standard time; empty when ``value`` is no instant."""
    moment = instant(value)
    if moment is None:
        return ""
    local = moment.astimezone(KST)
    return f"{local.year}년 {local.month}월 {local.day}일"
