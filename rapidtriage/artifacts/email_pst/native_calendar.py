"""Appointment, contact and task fields of a stored Outlook item ([MS-OXOCAL], [MS-OXOCNTC], [MS-OXOTASK])."""

from __future__ import annotations

import datetime as dt

from ...core.filetime import filetime_to_datetime
from ...core.pst import items as pst_items
from ...core.pst.calendar import read_recurrence, time_zone_name
from ...core.pst.errors import VALUE_UNREADABLE, PstError
from ...core.pst.items import StoredItem
from ...core.pst.ltp import split_multiple
from ...core.pst.named import (
    PSETID_ADDRESS,
    PSETID_APPOINTMENT,
    PSETID_COMMON,
    PSETID_MEETING,
    PSETID_TASK,
)
from .calendar import fallback_utc_offset
from .constants import WINDOWS_TZ_NAMES
from .values import iso

EXCEPTION_CLASS = "IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}"
_BUSY = {0: "free", 1: "tentative", 2: "busy", 3: "out-of-office", 4: "working-elsewhere"}
_STATE_CANCELED = 0x4
_START, _END, _LOCATION, _DURATION, _ALL_DAY = 0x820D, 0x820E, 0x8208, 0x8213, 0x8215
_RECURRENCE, _STATE, _BUSY_STATUS, _REPLACED_TIME, _PATTERN_TEXT, _ZONE_TEXT = 0x8216, 0x8217, 0x8205, 0x8228, 0x8232, 0x8234
_ZONE_DEFINITIONS = (0x825E, 0x8260)
_PHONES = {
    0x3A08: "business", 0x3A1B: "business2", 0x3A1C: "mobile", 0x3A09: "home", 0x3A2F: "home2", 0x3A1A: "primary",
    0x3A57: "company", 0x3A1F: "other", 0x3A02: "callback", 0x3A1E: "car", 0x3A1D: "radio", 0x3A2E: "assistant",
    0x3A24: "business-fax", 0x3A25: "home-fax", 0x3A23: "primary-fax",
}  # fmt: skip
_EMAIL_ADDRESSES = (0x8083, 0x8093, 0x80A3)
_LIST_MEMBERS = 0x8054
_TASK_STATES = {0: "not-started", 1: "in-progress", 2: "complete", 3: "waiting", 4: "deferred"}
_TASK_STATUS, _TASK_PERCENT, _TASK_START, _TASK_DUE, _TASK_COMPLETED = 0x8101, 0x8102, 0x8104, 0x8105, 0x810F
_TASK_OWNER, _TASK_ASSIGNER = 0x811F, 0x8121


def _local_offset(zone: str, moment: dt.datetime) -> dt.timedelta | None:
    name = WINDOWS_TZ_NAMES.get(zone)
    if name is None:
        return None
    try:
        from zoneinfo import ZoneInfo

        return moment.astimezone(ZoneInfo(name)).utcoffset()
    except (ImportError, ValueError, KeyError, OSError):
        return fallback_utc_offset(name, moment.replace(tzinfo=None))


def _event_time(ticks: int, *, all_day: bool, zone: str) -> str:
    """UTC time; the calendar date of an all-day appointment, which is stored as local midnight in UTC."""
    moment = filetime_to_datetime(ticks)
    if moment is None:
        return ""
    if all_day:
        offset = _local_offset(zone, moment)
        local = moment + offset if offset is not None else moment
        if (local.hour, local.minute) == (0, 0):
            return local.date().isoformat()
    return iso(moment)


def event_fields(item: StoredItem) -> dict[str, object]:
    """An event of :func:`.records.calendar_record` from an appointment or a changed occurrence of one."""
    values = item.values

    def named(number: int) -> int:
        return item.named(PSETID_APPOINTMENT, number)

    zone = ""
    for number in _ZONE_DEFINITIONS:
        zone = zone or time_zone_name(values.binary(named(number)))
    all_day = values.boolean(named(_ALL_DAY))
    start = values.filetime(named(_START)) or values.filetime(item.named(PSETID_COMMON, 0x8516))
    end = values.filetime(named(_END)) or values.filetime(item.named(PSETID_COMMON, 0x8517))
    minutes = values.integer(named(_DURATION))
    state = values.integer(named(_STATE))
    body, _source = item.body()
    organizer = values.text(pst_items.PR_REPRESENTING_NAME) or values.text(pst_items.PR_SENDER_NAME)
    address = values.text(pst_items.PR_REPRESENTING_SMTP) or values.text(pst_items.PR_REPRESENTING_ADDRESS)
    event: dict[str, object] = {
        "summary": item.subject,
        "dtstart": _event_time(start, all_day=all_day, zone=zone),
        "dtend": _event_time(end, all_day=all_day, zone=zone),
        "all_day": all_day,
        "timezone": zone or values.text(named(_ZONE_TEXT)),
        "timezone_status": "all-day" if all_day else "utc",
        "duration": f"PT{minutes}M" if minutes > 0 else "",
        "location": values.text(named(_LOCATION)),
        "organizer": f"{organizer} <{address}>" if organizer and address and organizer != address else organizer or address,
        "attendees": [str(recipient) for recipient in item.recipients],
        "uid": values.binary(item.named(PSETID_MEETING, 0x0003)).hex(),
        "status": "cancelled" if state & _STATE_CANCELED else _BUSY.get(values.integer(named(_BUSY_STATUS), -1), ""),
        "rrule": values.text(named(_PATTERN_TEXT)),
        "created": _utc(values.filetime(pst_items.PR_CREATION_TIME)),
        "last_modified": _utc(values.filetime(pst_items.PR_MODIFICATION_TIME)),
        "description": body,
    }
    pattern = values.binary(named(_RECURRENCE))
    if pattern:
        try:
            recurrence = read_recurrence(pattern)
            event["rrule"] = recurrence.rule
            event["exdates"] = [{"time": date, "all_day": True, "timezone_status": "all-day"} for date in recurrence.deleted_dates]
        except PstError as exc:
            item.problems.note(VALUE_UNREADABLE, f"{item.where} 반복 규칙: {exc}")
    replaced = values.filetime(named(_REPLACED_TIME))
    if replaced:
        event["recurrence_id"] = {"time": _utc(replaced), "all_day": False, "timezone_status": "utc"}
    return event


def _utc(ticks: int) -> str:
    moment = filetime_to_datetime(ticks)
    return iso(moment) if moment is not None else ""


def task_fields(item: StoredItem) -> dict[str, object]:
    """State, dates, owner and progress of a task; what the task does not hold is left out."""
    values = item.values

    def named(number: int) -> int:
        return item.named(PSETID_TASK, number)

    def date(number: int) -> str:
        # WHY: the format stores task dates as midnight in the user's own time zone, not in UTC ([MS-OXOTASK] 2.2.2.2.4, 2.2.2.2.5).
        return _utc(values.filetime(named(number))).removesuffix("T00:00:00Z")

    progress = values.real(named(_TASK_PERCENT))
    fields: dict[str, object] = {
        "task_status": _TASK_STATES.get(values.integer(named(_TASK_STATUS), -1), ""),
        "task_start": date(_TASK_START),
        "task_due": date(_TASK_DUE),
        "task_completed": date(_TASK_COMPLETED),
        "task_owner": values.text(named(_TASK_OWNER)),
        "task_assigner": values.text(named(_TASK_ASSIGNER)),
        "task_percent_complete": round(progress * 100) if progress is not None and 0 <= progress <= 1 else "",
    }
    return {key: value for key, value in fields.items() if value != ""}


def contact_card(item: StoredItem) -> dict[str, object]:
    """A card of :func:`.records.contact_record`; a distribution list gives the addresses of its members."""
    values = item.values
    given, surname = values.text(0x3A06), values.text(0x3A11)
    file_as = values.text(item.named(PSETID_ADDRESS, 0x8005))
    emails = [values.text(item.named(PSETID_ADDRESS, number)) for number in _EMAIL_ADDRESSES]
    emails += _list_members(item)
    return {
        "display_name": values.text(pst_items.PR_DISPLAY_NAME) or file_as or " ".join(part for part in (surname, given) if part) or item.subject,
        "emails": [address for address in emails if address],
        "phones": [number for number in (values.text(prop) for prop in _PHONES) if number],
        "organization": values.text(0x3A16),
        "title": values.text(0x3A17),
    }


def _list_members(item: StoredItem) -> list[str]:
    """Addresses in the one-off entry ids of a distribution list ([MS-OXOCNTC] 2.2.2.2.2, [MS-OXCDATA] 2.2.5.1)."""
    found = item.values.raw(item.named(PSETID_ADDRESS, _LIST_MEMBERS))
    members: list[str] = []
    for entry in split_multiple(found[1]) if found else []:
        if len(entry) < 24:
            continue
        wide = int.from_bytes(entry[22:24], "little") & 0x8000
        if wide:
            parts = entry[24:].decode("utf-16-le", errors="replace").split("\0")
        else:
            parts = item.values.code_page.decode(entry[24:])[0].split("\0")
        name, _kind, address = (*parts, "", "", "")[:3]
        members.append(f"{name} <{address}>" if name and address and name != address else address or name)
    return members
