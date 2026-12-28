"""Appointment fields: recurrence pattern ([MS-OXOCAL] 2.2.1.44) and time zone names (2.2.1.41)."""

from __future__ import annotations

import datetime as dt
import struct
from dataclasses import dataclass, field

from .errors import PstError

_DAILY, _WEEKLY, _MONTHLY, _YEARLY = 0x200A, 0x200B, 0x200C, 0x200D
_FREQUENCIES = {_DAILY: "DAILY", _WEEKLY: "WEEKLY", _MONTHLY: "MONTHLY", _YEARLY: "YEARLY"}
_WEEKDAYS = ("SU", "MO", "TU", "WE", "TH", "FR", "SA")
_BY_DAY, _BY_WEEK, _BY_MONTH_DAY, _BY_NTH, _BY_MONTH_END = 0, 1, 2, 3, 4
_ENDS_ON_DATE, _ENDS_AFTER_COUNT = 0x2021, 0x2022
_EPOCH = dt.datetime(1601, 1, 1)
_LAST_MINUTE = 0x5AE980DF
_MAX_DATES = 10_000


@dataclass
class Recurrence:
    rule: str
    deleted_dates: list[str] = field(default_factory=list)


def _minutes(value: int) -> dt.datetime:
    return _EPOCH + dt.timedelta(minutes=value)


def _weekdays(mask: int) -> str:
    return ",".join(name for bit, name in enumerate(_WEEKDAYS) if mask >> bit & 1)


def read_recurrence(data: bytes) -> Recurrence:
    """The RFC 5545 rule and the removed dates (local calendar dates) of a PidLidAppointmentRecur value."""
    try:
        frequency, kind, calendar, _first, period = struct.unpack_from("<HHHII", data, 4)
        if frequency not in _FREQUENCIES:
            raise PstError("알 수 없는 반복 주기")
        if calendar not in (0, 1):
            raise PstError(f"양력이 아닌 달력({calendar})의 반복 규칙")
        position = 22
        parts = [f"FREQ={_FREQUENCIES[frequency]}"]
        if frequency == _DAILY:
            period //= 1440
        elif frequency == _YEARLY:
            period //= 12
        if kind == _BY_WEEK:
            mask = struct.unpack_from("<I", data, position)[0]
            position += 4
            if frequency == _DAILY:
                parts, period = ["FREQ=WEEKLY"], 1
            parts.append(f"BYDAY={_weekdays(mask)}")
        elif kind in (_BY_MONTH_DAY, _BY_MONTH_END):
            day = struct.unpack_from("<I", data, position)[0]
            position += 4
            parts.append(f"BYMONTHDAY={-1 if day == 31 else day}")
        elif kind == _BY_NTH:
            mask, nth = struct.unpack_from("<II", data, position)
            position += 8
            parts.extend((f"BYDAY={_weekdays(mask)}", f"BYSETPOS={-1 if nth == 5 else nth}"))
        elif kind != _BY_DAY:
            raise PstError(f"지원하지 않는 반복 형식 0x{kind:X}")
        if period > 1:
            parts.insert(1, f"INTERVAL={period}")
        end_type, count, first_day, deleted = struct.unpack_from("<4I", data, position)
        # RFC 5545 defaults to Monday. For a Sunday start, only a Sunday
        # occurrence can cross that boundary in an interval of multiple weeks.
        if kind == _BY_WEEK and period > 1 and (first_day != 0 or mask & 1):
            if first_day >= len(_WEEKDAYS):
                raise PstError("잘못된 주 시작 요일")
            parts.append(f"WKST={_WEEKDAYS[first_day]}")
        position += 16
        if deleted > _MAX_DATES:
            raise PstError("손상된 반복 규칙")
        removed = struct.unpack_from(f"<{deleted}I", data, position)
        position += deleted * 4
        modified = struct.unpack_from("<I", data, position)[0]
        if modified > _MAX_DATES:
            raise PstError("손상된 반복 규칙")
        kept = set(struct.unpack_from(f"<{modified}I", data, position + 4))
        position += 4 + modified * 4
        start, end = struct.unpack_from("<II", data, position)
        if frequency == _YEARLY:
            parts.insert(1, f"BYMONTH={_minutes(start).month}")
        if end_type == _ENDS_AFTER_COUNT:
            parts.append(f"COUNT={count}")
        elif end_type == _ENDS_ON_DATE and end < _LAST_MINUTE:
            parts.append(f"UNTIL={_minutes(end):%Y%m%d}")
        # WHY: the format lists a changed occurrence as deleted too; only dates that are not also modified were removed.
        dates = [_minutes(value).date().isoformat() for value in removed if value not in kept]
    except (struct.error, OverflowError) as exc:
        raise PstError("중간에 끊긴 반복 규칙") from exc
    return Recurrence(";".join(parts), dates)


def time_zone_name(definition: bytes) -> str:
    """The Windows zone key name in a PidLidAppointmentTimeZoneDefinition value, ``""`` when there is none."""
    if len(definition) < 8 or definition[:2] != b"\x02\x01":
        return ""
    length = int.from_bytes(definition[6:8], "little")
    return definition[8 : 8 + length * 2].decode("utf-16-le", errors="ignore").rstrip("\0")
