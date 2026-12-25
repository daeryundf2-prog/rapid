"""Field lookups and comparison text for decoded and imported rows of the Windows collectors."""

from __future__ import annotations

from collections.abc import Mapping

from .._shared import normalize_key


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
