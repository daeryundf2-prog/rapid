"""Text and hash helpers of cloud API records."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping


def hash_token(value: str) -> str:
    if not value:
        return ""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def text_value(value: object) -> str:
    if value in (None, ""):
        return ""
    return str(value)


def mapping_field(source: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``source[key]`` when it is a mapping, else an empty mapping."""
    value = source.get(key)
    return value if isinstance(value, Mapping) else {}
