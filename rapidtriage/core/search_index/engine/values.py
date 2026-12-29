"""Parsing of query values: wildcards, durations, sizes and times."""

from __future__ import annotations

import datetime as dt
import re

from ..query import QueryError, Value
from ..textutil import Zone, as_zone, epoch_ms, parse_offset

TS_LAST_MS = 253_402_300_799_999  # 9999-12-31T23:59:59.999Z
DURATION_RE = re.compile(r"^(\d{1,6})\s*([smhdw])$", re.IGNORECASE)
RELATIVE_RE = re.compile(r"^([+-])(\d{1,6})([smhdw])$", re.IGNORECASE)
TIME_RE = re.compile(
    r"^(?P<y>\d{4})(?:-(?P<mo>\d{2})(?:-(?P<d>\d{2})(?:[T ](?P<h>\d{2}):(?P<mi>\d{2})(?::(?P<s>\d{2})(?:\.(?P<f>\d{1,9}))?)?)?)?)?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)
SIZE_RE = re.compile(r"^(\d{1,20}(?:\.\d{1,6})?)\s*(b|kb|mb|gb|tb|k|m|g|t)?$", re.IGNORECASE)
UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
SIZE_UNITS = {"b": 1, "": 1, "k": 1024, "kb": 1024, "m": 1024**2, "mb": 1024**2, "g": 1024**3, "gb": 1024**3, "t": 1024**4, "tb": 1024**4}


# ---------------------------------------------------------------------------
# value helpers
# ---------------------------------------------------------------------------


def ascii_lower(text: str) -> str:
    return "".join(char.lower() if char.isascii() else char for char in text)


def like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def glob_to_like(text: str) -> str:
    """User glob (``*``/``?``) -> LIKE pattern with ``\\`` escape."""
    return like_escape(text).replace("*", "%").replace("?", "_")


def glob_escape(text: str) -> str:
    """Literal text for SQLite GLOB (metacharacters bracketed); ``*``/``?`` kept as wildcards."""
    return text.replace("[", "[[]")


def _items(value: Value) -> list[Value]:
    return value.items if value.kind == "list" else [value]


def _scalar(value: Value, field_name: str) -> str:
    if value.kind in {"token", "phrase"}:
        return value.text.strip()
    raise QueryError(f"{field_name}: 값 형식이 맞지 않습니다", value.pos)


def _bool(value: Value, field_name: str) -> bool:
    text = _scalar(value, field_name).lower()
    if text in {"true", "yes", "1"}:
        return True
    if text in {"false", "no", "0"}:
        return False
    raise QueryError(f"{field_name}: 값은 true 또는 false여야 합니다", value.pos)


def parse_duration(text: str, position: int, *, label: str) -> int:
    match = DURATION_RE.match(text.strip())
    if match is None:
        raise QueryError(f"{label} 기간은 5m·6h·2d 같은 형식이어야 합니다", position)
    return int(match.group(1)) * UNIT_SECONDS[match.group(2).lower()]


def parse_size(text: str, position: int) -> int:
    match = SIZE_RE.match(text.strip())
    if match is None:
        raise QueryError("크기는 100KB·5MB 같은 형식이어야 합니다", position)
    # WHY: a float can round an exact byte count to the adjacent file's size.
    whole, _, fraction = match.group(1).partition(".")
    scale = 10 ** len(fraction)
    value = int(whole + fraction) * SIZE_UNITS[(match.group(2) or "").lower()]
    if value > 2**62 * scale:
        raise QueryError("크기가 너무 큽니다", position)
    return value // scale


def resolve_time(text: str, position: int, *, end: bool, tz: Zone, ref_ms: int | None) -> int | None:
    """Bound of ``time:[a .. b]`` -> epoch ms; the end bound is inclusive to its precision."""
    value = text.strip()
    if not value:
        return None
    lowered = value.lower()
    if lowered in {"ref", "now"}:
        if ref_ms is None:
            raise QueryError("기준 시각(ref)을 정할 수 없습니다. options.reference_ts를 주세요", position)
        return ref_ms
    relative = RELATIVE_RE.match(lowered)
    if relative is not None:
        if ref_ms is None:
            raise QueryError("상대 시각에는 기준 시각(options.reference_ts)이 필요합니다", position)
        sign = -1 if relative.group(1) == "-" else 1
        return ref_ms + sign * int(relative.group(2)) * UNIT_SECONDS[relative.group(3)] * 1000
    match = TIME_RE.match(value)
    if match is None:
        raise QueryError(f"시각 형식을 알 수 없습니다: {value} (예: 2025-05-28, 2025-05-28T19:00+09:00, -7d, ref)", position)
    parts = match.groupdict()
    zone: Zone = tz
    if parts["tz"]:
        parsed_zone = dt.timedelta(0) if parts["tz"] == "Z" else parse_offset(parts["tz"])
        if parsed_zone is None:
            raise QueryError(f"시간대 오프셋이 올바르지 않습니다: {parts['tz']} (예: +09:00, -05:30, Z)", position)
        zone = parsed_zone
    try:
        year = int(parts["y"])
        month = int(parts["mo"] or 1)
        day = int(parts["d"] or 1)
        hour = int(parts["h"] or 0)
        minute = int(parts["mi"] or 0)
        second = int(parts["s"] or 0)
        micro = int((parts["f"] or "0")[:6].ljust(6, "0"))
        moment = dt.datetime(year, month, day, hour, minute, second, micro, tzinfo=as_zone(zone))
        start_ms = epoch_ms(moment)
    except (ValueError, OverflowError) as exc:
        raise QueryError(f"없거나 다룰 수 없는 날짜·시각입니다: {value}", position) from exc
    # WHY: ZoneInfo accepts skipped and repeated wall times. Neither identifies one UTC instant, while a date
    # alone still denotes the whole local day.
    if parts["h"] and moment.utcoffset() != moment.replace(fold=1).utcoffset():
        raise QueryError(f"시간대 전환으로 없거나 두 번 나타나는 시각입니다. UTC 오프셋을 함께 입력하세요 ({value})", position)
    if not end or parts["f"]:
        return start_ms
    try:
        if parts["s"]:
            step = dt.timedelta(seconds=1)
        elif parts["mi"]:
            step = dt.timedelta(minutes=1)
        elif parts["d"]:
            step = dt.timedelta(days=1)
        elif parts["mo"]:
            nxt = moment.replace(year=year + (month == 12), month=1 if month == 12 else month + 1)
            return epoch_ms(nxt) - 1
        else:
            return epoch_ms(moment.replace(year=year + 1)) - 1
        return epoch_ms(moment + step) - 1
    except (ValueError, OverflowError):
        return TS_LAST_MS  # the end of year 9999: one step later is past datetime's range


def splits_millisecond(bound: str | None, *, end: bool) -> bool:
    """Whether ``bound`` lies inside a millisecond, so the index (whole milliseconds) cannot place a record beside it.

    ``.1450000`` starts one and ``.9999999`` ends one: the end bound is inclusive to its precision."""
    finer = re.search(r"\.\d{3}(\d+)", bound or "")
    return finer is not None and bool(finer[1].strip("9" if end else "0"))
