"""Field, number and digest readers shared by the media records."""

from __future__ import annotations


def parse_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return round(float(value if isinstance(value, (int, float)) else str(value).strip()), 6)
    except (TypeError, ValueError, OverflowError):
        return None
