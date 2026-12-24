"""Field, number and digest readers shared by the media records."""

from __future__ import annotations

import math


def parse_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(value) if isinstance(value, float) else int(str(value).strip())
    # WHY: ffprobe's JSON format can hold Infinity, or a number such as 1e999 that Python reads as infinity.
    except (TypeError, ValueError, OverflowError):
        return None


def parse_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value) if isinstance(value, (int, float)) else float(str(value).strip())
    except (TypeError, ValueError, OverflowError):
        return None
    return round(number, 6) if math.isfinite(number) else None
