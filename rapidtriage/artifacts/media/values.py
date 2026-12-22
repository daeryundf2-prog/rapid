"""Field, number and digest readers shared by the media records."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping


def mapping_field(row: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``row[key]`` when it is a mapping, else an empty one."""
    value = row.get(key)
    return value if isinstance(value, Mapping) else {}


def parse_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return round(float(value), 6)
    try:
        return round(float(str(value).strip()), 6)
    except (TypeError, ValueError):
        return None


def stable_payload_sha256(value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
