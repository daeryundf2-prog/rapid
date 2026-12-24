"""Field, number and digest readers shared by the media records."""

from __future__ import annotations

import math


def parse_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return round(float(value if isinstance(value, (int, float)) else str(value).strip()), 6)
    except (TypeError, ValueError, OverflowError):
        return None
