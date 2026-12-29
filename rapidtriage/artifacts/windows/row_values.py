"""Field lookups and comparison text for decoded and imported rows of the Windows collectors."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import normalize_key
from .._written_time import is_clock_only, is_day_only, read_time


def normalized_fields(row: Mapping[str, object]) -> dict[str, object]:
    """``row`` keyed by :func:`normalize_key`, ready for :func:`first_value`."""
    return {normalize_key(key): value for key, value in row.items()}


def first_value(row: Mapping[str, object], *keys: str) -> object:
    """First non-empty field of a row that is already keyed by :func:`normalize_key`."""
    for key in keys:
        value = row.get(normalize_key(key))
        if value not in (None, ""):
            return value
    return ""


def split_export_time(row: Mapping[str, object]) -> tuple[str, str, str] | None:
    """Original, ISO time and status of a valid date and clock written in separate columns."""
    day, clock = (str(row.get(key) or "").strip() for key in ("date", "time"))
    if not (is_day_only(day) and is_clock_only(clock)):
        return None
    original = f"{day} {clock}"
    stamp, status = read_time(original)
    return (original, stamp, status) if stamp else None
