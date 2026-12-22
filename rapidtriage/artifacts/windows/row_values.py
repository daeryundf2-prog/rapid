"""Field lookups and comparison text for decoded and imported rows of the Windows collectors."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence

from .._shared import normalize_key, normalized_diff_value


def diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    """Row details completed with the row's own fields; a detail of the same name wins."""
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def keyed_rows(
    records: Sequence[Mapping[str, object]],
    normalize: Callable[[Mapping[str, object]], tuple[str, dict[str, str]]],
) -> dict[str, dict[str, str]]:
    """Normalized rows by key; a later row of one key wins and rows without a key are left out."""
    return {key: row for key, row in map(normalize, records) if key}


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


def first_alias(row: Mapping[str, object], *aliases: str) -> object:
    """First non-empty field of a row with original field names."""
    normalized = {normalize_key(key): value for key, value in row.items()}
    for alias in aliases:
        value = normalized.get(normalize_key(alias))
        if value not in (None, ""):
            return value
    return ""


def first_present(*values: object) -> object:
    for value in values:
        if value not in (None, ""):
            return value
    return ""


def normalized_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return normalized_diff_value(text)


def normalized_bool_text(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalized_diff_value(value)
    if text in {"1", "yes", "y", "true", "enabled"}:
        return "true"
    if text in {"0", "no", "n", "false", "disabled"}:
        return "false"
    return text


def normalized_diff_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[,;|]", value) if part.strip()]
    elif isinstance(value, Sequence):
        parts = [str(item).strip() for item in value if str(item).strip()]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))
