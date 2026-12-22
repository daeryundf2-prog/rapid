"""Normalized filter options of the files scan."""

from __future__ import annotations

import datetime as dt
from collections.abc import Sequence

from ..textnorm import normalize_search_text
from .categories import CATEGORY_RULES, DEFAULT_FILE_CATEGORIES


class FileScanError(ValueError):
    """Raised when invalid file scan options are provided."""


def normalize_categories(categories: Sequence[str] | None) -> list[str]:
    selected = list(categories or DEFAULT_FILE_CATEGORIES)
    normalized: list[str] = []
    seen = set()
    for category in selected:
        key = category.lower()
        if key not in CATEGORY_RULES:
            raise FileScanError(f"unsupported category: {category}")
        if key in seen:
            continue
        seen.add(key)
        normalized.append(key)
    return normalized


def normalize_text_filters(values: Sequence[str] | None) -> list[str]:
    normalized: list[str] = []
    for value in values or []:
        key = normalize_search_text(value.strip())
        if key:
            normalized.append(key)
    return normalized


def normalize_extensions(values: Sequence[str] | None) -> list[str]:
    normalized: list[str] = []
    for value in values or []:
        key = value.strip().lower()
        if not key:
            continue
        if not key.startswith("."):
            key = f".{key}"
        normalized.append(key)
    return sorted(set(normalized))


def parse_modified_bound(value: str | None) -> dt.datetime | None:
    if value is None:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError as exc:
        raise FileScanError(f"invalid ISO timestamp: {value}") from exc
    if parsed.tzinfo is not None:
        try:
            return parsed.astimezone().replace(tzinfo=None)
        except (OverflowError, OSError) as exc:
            raise FileScanError(f"ISO timestamp out of range: {value}") from exc
    return parsed


def normalized_name_mismatch(name: str, filters: Sequence[str]) -> bool:
    """``filters`` come from ``normalize_text_filters`` (NFC + casefold)."""
    lowered = normalize_search_text(name)
    return any(fragment not in lowered for fragment in filters)


def normalized_path_mismatch(path: str, filters: Sequence[str]) -> bool:
    lowered = normalize_search_text(path)
    return any(fragment not in lowered for fragment in filters)
