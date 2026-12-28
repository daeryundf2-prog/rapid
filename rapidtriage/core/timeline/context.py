"""Locator-sized context copied from a row into its event."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

TIMESTAMP_LIKE_KEY_RE = re.compile(r"(_at|_time|^timestamp|_timestamp|_date)$")
CONTEXT_EXCLUDED_KEY_RE = re.compile(r"(_hash|_sha256|_hashes|_fingerprint)$")
MAX_CONTEXT_VALUE_LENGTH = 256


# Context copied into an event is a pointer, not a copy of the row: the row
# itself stays in the artifacts output (``details.source_record``).
CONTEXT_DROP_KEYS: frozenset[str] = frozenset(
    {
        "parser",
        "parser_version",
        "coverage_status",
        "source_format",
        "commercial_grade_ready",
        "validation_guidance",
        "timestamp",
        "timestamp_kind",
        "timestamp_label",
        "timestamp_timezone",
        "timestamp_source",
        "timestamp_semantics",
        "timestamp_note",
        "event_tags",
        "channel_family",
        "raw_preview",
        "source_file_mtime",
        "source_file_ctime",
        "source_file_atime",
        "row_kind",
        "provider",
        "kind",
        "artifact_type",
        "field_path",
        "source_record",
    }
)
CONTEXT_DROP_KEY_RE = re.compile(r"(_raw|_filetime|droid|_hex|_bytes|_b64|_base64|_mac_address)$|droid_|^source_file_mtime_|(_at|timestamp)_origin$")


def compact_event_context(context: Mapping[str, object], *, event_path: str) -> dict[str, object]:
    """Locator-sized context: no copied tool fields, no other times of the
    row (they are their own events), no ``source_path`` equal to the event
    path, strings shortened."""
    compact: dict[str, object] = {}
    for key, value in context.items():
        name = str(key)
        if name in CONTEXT_DROP_KEYS or CONTEXT_DROP_KEY_RE.search(name):
            continue
        if name in ("source_path", "path") and str(value) == event_path:
            continue
        if TIMESTAMP_LIKE_KEY_RE.search(name):
            continue
        if isinstance(value, str):
            value = _short(value, MAX_CONTEXT_VALUE_LENGTH)
        compact[name] = value
    return compact


def _short(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "…"


def collect_scalar_context(value: Mapping[str, object], *, skip_keys: set[str]) -> dict[str, object]:
    context: dict[str, object] = {}
    for key, item in value.items():
        if key in skip_keys or isinstance(item, (dict, list)):
            continue
        if CONTEXT_EXCLUDED_KEY_RE.search(str(key)):
            continue
        if isinstance(item, str) and len(item) > MAX_CONTEXT_VALUE_LENGTH:
            item = item[:MAX_CONTEXT_VALUE_LENGTH] + "…"
        context[key] = item
    return context


def collect_selected_context(value: Mapping[str, object], keys: Sequence[str]) -> dict[str, object]:
    context: dict[str, object] = {}
    for key in keys:
        item = value.get(key)
        if item in (None, "", []):
            continue
        if isinstance(item, str) and len(item) > MAX_CONTEXT_VALUE_LENGTH:
            item = item[:MAX_CONTEXT_VALUE_LENGTH] + "…"
        context[key] = item
    return context
