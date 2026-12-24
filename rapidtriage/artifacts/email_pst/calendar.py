"""iCalendar events and vCard contacts."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping

from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .constants import (
    DST_TZ_RULES,
    EXPORT_ITEM_LIMIT,
    FIXED_TZ_FIRST_YEAR,
    FIXED_TZ_OFFSETS,
    ICS_EVENT_LIMIT,
    WINDOWS_TZ_NAMES,
)
from .values import iso

# --- RFC 5545 / RFC 6350 content lines ------------------------------------------------------


def unfold_content_lines(text: str) -> list[tuple[str, int]]:
    """Unfolded logical lines with the character offset of their first physical line."""
    lines: list[tuple[str, int]] = []
    # WHY: RFC 5545 treats U+2028 as text. Splitting there can turn a description into event fields.
    for physical in re.finditer(r"[^\r\n]+", text):
        line = physical.group()
        if line[0] in (" ", "\t") and lines:
            previous, start = lines[-1]
            lines[-1] = (previous + line[1:], start)
        else:
            lines.append((line, physical.start()))
    return lines


def split_content_line(line: str) -> tuple[str, dict[str, str], str]:
    """``NAME;PARAM=a;PARAM2="b:c":value`` -> (NAME, params, value); colons inside quotes kept."""
    in_quotes = False
    split_at = -1
    for index, char in enumerate(line):
        if char == '"':
            in_quotes = not in_quotes
        elif char == ":" and not in_quotes:
            split_at = index
            break
    if split_at < 0:
        return "", {}, ""
    head, value = line[:split_at], line[split_at + 1 :]
    parts = re.split(r';(?=(?:[^"]*"[^"]*")*[^"]*$)', head)
    name = parts[0].strip().upper()
    if "." in name:  # vCard group prefix (item1.EMAIL)
        name = name.rsplit(".", 1)[1]
    params: dict[str, str] = {}
    for part in parts[1:]:
        key, _eq, raw = part.partition("=")
        params[key.strip().upper()] = raw.strip().strip('"')
    return name, params, value


def unescape_text(value: str) -> str:
    return re.sub(r"\\([\\;,nN])", lambda match: "\n" if match.group(1) in "nN" else match.group(1), value)


def text_components(value: str) -> list[str]:
    """Unescaped fields of a compound value (N, ORG); ``\\;`` is text, not a separator (RFC 6350 3.4)."""
    parts: list[str] = []
    start = 0
    for match in re.finditer(r"\\.|;", value):
        if match.group() == ";":
            parts.append(unescape_text(value[start : match.start()]))
            start = match.end()
    parts.append(unescape_text(value[start:]))
    return parts


def _nth_sunday(year: int, month: int, nth: int) -> dt.date:
    first = dt.date(year, month, 1)
    return first + dt.timedelta(days=(6 - first.weekday()) % 7 + 7 * (nth - 1))


def _last_sunday(year: int, month: int) -> dt.date:
    last = (dt.date(year + 1, 1, 1) if month == 12 else dt.date(year, month + 1, 1)) - dt.timedelta(days=1)
    return last - dt.timedelta(days=(last.weekday() + 1) % 7)


def fallback_utc_offset(zone: str, wall: dt.datetime) -> dt.timedelta | None:
    """UTC offset of local wall time ``wall`` in ``zone`` without tzdata; ``None`` = cannot tell.

    Ambiguous / skipped hours resolve like ``zoneinfo`` with ``fold=0``.
    """
    if zone in FIXED_TZ_OFFSETS:
        if wall.year < FIXED_TZ_FIRST_YEAR.get(zone, 0):
            return None
        return dt.timedelta(minutes=FIXED_TZ_OFFSETS[zone])
    rule = DST_TZ_RULES.get(zone)
    if rule is None:
        return None
    standard = dt.timedelta(minutes=rule[0])
    hour = dt.timedelta(hours=1)
    if rule[1] == "us":
        if wall.year < 2007:
            return None
        start = dt.datetime.combine(_nth_sunday(wall.year, 3, 2), dt.time(3))
        end = dt.datetime.combine(_nth_sunday(wall.year, 11, 1), dt.time(2))
    else:
        if wall.year < 1996:
            return None
        start = dt.datetime.combine(_last_sunday(wall.year, 3), dt.time(1)) + standard + hour
        end = dt.datetime.combine(_last_sunday(wall.year, 10), dt.time(1)) + standard + hour
    return standard + hour if start <= wall < end else standard


def parse_ics_time(value: str, params: Mapping[str, str]) -> tuple[str, bool, str, str]:
    """(ISO time, all-day, time-zone label, ``timezone_status``).

    UTC ``Z`` -> ISO Z; TZID -> UTC via zoneinfo, else via the built-in offset table; a TZID that
    cannot be converted keeps the local wall time (no ``Z``) with status ``unconverted``.
    A leap second (``235960``) reads as second 59 (RFC 5545 3.3.12).
    """
    text = value.strip()
    if params.get("VALUE", "").upper() == "DATE" or re.fullmatch(r"\d{8}", text):
        try:
            return dt.datetime.strptime(text[:8], "%Y%m%d").date().isoformat(), True, "", "all-day"
        except ValueError:
            return "", True, "", ""
    match = re.fullmatch(r"(\d{8})T(\d{6})(Z?)", re.sub(r"60(Z?)$", r"59\1", text))
    if not match:
        return "", False, "", ""
    try:
        moment = dt.datetime.strptime(match.group(1) + match.group(2), "%Y%m%d%H%M%S")
    except ValueError:
        return "", False, "", ""
    if match.group(3):
        return iso(moment.replace(tzinfo=dt.timezone.utc)), False, "UTC", "utc"
    tzid = params.get("TZID", "")
    if not tzid:
        return moment.isoformat(), False, "floating(시간대 없음)", "floating"
    zone = WINDOWS_TZ_NAMES.get(tzid, tzid)
    try:
        from zoneinfo import ZoneInfo

        converted = iso(moment.replace(tzinfo=ZoneInfo(zone)))
        if converted:
            return converted, False, tzid, "converted"
    except (ImportError, ValueError, KeyError, OSError):
        pass
    offset = fallback_utc_offset(zone, moment)
    converted = iso(moment.replace(tzinfo=dt.timezone(offset))) if offset is not None else ""
    if converted:
        return converted, False, tzid, "converted-offset-table"
    return moment.isoformat(), False, f"{tzid} (변환 안 함)", "unconverted"


def mail_address(value: str, params: Mapping[str, str]) -> str:
    address = re.sub(r"^mailto:", "", value.strip(), flags=re.IGNORECASE)
    name = params.get("CN", "")
    return f"{name} <{address}>" if name and address else (address or name)


def parse_ics_events(text: str, *, limit: int = ICS_EVENT_LIMIT) -> tuple[list[dict[str, object]], int]:
    """VEVENT dicts (bounded) and the number of malformed/unterminated components."""
    events: list[dict[str, object]] = []
    errors = 0
    stack: list[str] = []
    current: dict[str, object] | None = None
    for line, offset in unfold_content_lines(text):
        name, params, value = split_content_line(line)
        if not name:
            errors += 1
            continue
        if name == "BEGIN":
            component = value.strip().upper()
            stack.append(component)
            if component == "VEVENT":
                if current is not None:
                    errors += 1
                current = {"source_char_offset": offset, "attendees": [], "attachments": [], "exdates": []}
            continue
        if name == "END":
            component = value.strip().upper()
            if stack and stack[-1] == component:
                stack.pop()
            if component == "VEVENT" and current is not None:
                events.append(current)
                current = None
                if len(events) >= limit:
                    break
            continue
        if current is None or (stack and stack[-1] != "VEVENT"):
            continue  # VCALENDAR properties, VALARM / VTIMEZONE sub-components
        if name in ("DTSTART", "DTEND", "CREATED", "LAST-MODIFIED", "DTSTAMP"):
            moment, all_day, tz_label, tz_status = parse_ics_time(value, params)
            current[name.lower().replace("-", "_")] = moment
            if tz_status in ("floating", "unconverted"):
                current[f"{name.lower().replace('-', '_')}_timezone"] = UNDECLARED_WALL_CLOCK_TIMEZONE
            if name == "DTSTART":
                current["all_day"] = all_day
                current["timezone"] = tz_label
                current["timezone_status"] = tz_status
        elif name == "ATTENDEE":
            current["attendees"].append(mail_address(value, params))  # type: ignore[union-attr]
        elif name == "ORGANIZER":
            current["organizer"] = mail_address(value, params)
        elif name == "ATTACH":
            current["attachments"].append(params.get("FILENAME") or params.get("X-FILENAME") or value[:200])  # type: ignore[union-attr]
        elif name == "EXDATE":
            # Every EXDATE line and every comma-separated value, each with its original text and parameters.
            current["exdates"].extend(ics_date_values(value, params))  # type: ignore[union-attr]
        elif name == "RECURRENCE-ID":
            current["recurrence_id"] = ics_date_values(value, params)[0]
        elif name in ("SUMMARY", "LOCATION", "DESCRIPTION", "UID", "STATUS", "RRULE", "DURATION", "CLASS", "URL", "SEQUENCE"):
            current[name.lower()] = unescape_text(value)
    if current is not None:
        errors += 1  # unterminated VEVENT: not emitted
    return events, errors


def ics_date_values(value: str, params: Mapping[str, str]) -> list[dict[str, object]]:
    """RFC 5545 DATE / DATE-TIME list property values: original text, all parameters (TZID, VALUE, RANGE)
    and the normalised time from ``parse_ics_time``, so an occurrence can be matched to its series."""
    items: list[dict[str, object]] = []
    for raw in value.split(","):
        moment, all_day, _label, tz_status = parse_ics_time(raw, params)
        items.append(
            {"value": raw.strip(), "params": dict(params), "time": moment, "all_day": all_day, "timezone_status": tz_status}
        )
    return items


def parse_vcards(text: str, *, limit: int = EXPORT_ITEM_LIMIT) -> list[dict[str, object]]:
    cards: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    for line, _offset in unfold_content_lines(text):
        name, params, value = split_content_line(line)
        if name == "BEGIN" and value.strip().upper() == "VCARD":
            current = {"emails": [], "phones": []}
        elif name == "END" and value.strip().upper() == "VCARD" and current is not None:
            cards.append(current)
            current = None
            if len(cards) >= limit:
                break
        elif current is not None:
            if name == "FN":
                current["display_name"] = unescape_text(value)
            elif name == "N" and not current.get("display_name"):
                parts = text_components(value)
                current["display_name"] = " ".join(part for part in (parts[1:2] + parts[:1]) if part)
            elif name == "EMAIL":
                current["emails"].append(value.strip())  # type: ignore[union-attr]
            elif name == "TEL":
                current["phones"].append(re.sub(r"^tel:", "", value.strip(), flags=re.IGNORECASE))  # type: ignore[union-attr]
            elif name == "ORG":
                current["organization"] = " ".join(text_components(value)).strip()
            elif name == "TITLE":
                current["title"] = unescape_text(value)
    return cards
