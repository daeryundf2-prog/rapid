"""Event log record keys, EventData fields and field comparison."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping, Sequence

from .field_aliases import (
    EVTX_EVENT_DATA_KEY_MARKERS,
    EVTX_EVENT_DATA_PREFIXES,
    EVTX_FIELD_ALIASES,
)
from .field_diff import (
    build_field_index,
    common_record_pairs,
    diff_common_fields,
    field_indexes,
)
from .limits import MAX_RECORD_FIELD_DIFF_ROWS
from .normalize import first_value, normalize_field_value, normalize_key


def record_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    return build_field_index(
        rows,
        limit=MAX_RECORD_FIELD_DIFF_ROWS,
        key_variants=evtx_record_key_variants,
        normalized_fields=evtx_normalized_fields,
    )


def evtx_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for canonical, aliases in EVTX_FIELD_ALIASES.items():
        value = first_value(row, aliases)
        if value is not None and str(value).strip():
            fields[canonical] = normalize_field_value(value)
    if fields.get("event_created_at"):
        # Compare timestamp semantics, not per-tool text formatting.
        fields["event_created_at"] = evtx_timestamp_identity(fields["event_created_at"])
    fields.update(evtx_event_data_fields(row))
    return fields


def evtx_record_key_variants(row: Mapping[str, object]) -> list[str]:
    record_id = first_value(row, EVTX_FIELD_ALIASES["event_record_id"])
    channel = first_value(row, EVTX_FIELD_ALIASES["channel"])
    provider = first_value(row, EVTX_FIELD_ALIASES["provider_name"])
    event_id = first_value(row, EVTX_FIELD_ALIASES["event_id"])
    timestamp = evtx_timestamp_identity(first_value(row, EVTX_FIELD_ALIASES["event_created_at"]))
    has_record_id = record_id is not None
    has_event_identity = bool(provider and event_id)
    keys = []
    if has_record_id:
        keys.append(normalize_key(f"evtx-record:{record_id}"))
        if channel is not None and str(channel).strip():
            keys.insert(0, normalize_key(f"evtx-record:{channel}:{record_id}"))
    if has_event_identity:
        keys.append(normalize_key(f"evtx-event:{provider}:{event_id}"))
    # Physical record ids renumber in exported channels and BinXML System
    # EventRecordID is not always decoded, so a timestamp-anchored identity
    # gives the trusted diff a stable join across tools. The timestamp
    # variant is gated on EVTX-signal fields so unrelated tabular rows that
    # merely carry a timestamp cannot collide across datasets.
    if timestamp and (has_record_id or has_event_identity):
        if has_event_identity:
            keys.append(normalize_key(f"evtx-event:{provider}:{event_id}:{timestamp}"))
        keys.append(normalize_key(f"evtx-record:ts:{timestamp}"))
    return list(dict.fromkeys(keys))


def evtx_timestamp_identity(value: object) -> str:
    """Normalize EVTX timestamps (ISO or EvtxECmd style) to microsecond UTC text."""
    text = str(value or "").strip()
    if not text:
        return ""
    candidate = text.replace(" ", "T")
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    fraction_match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", candidate)
    if fraction_match:
        fraction = (fraction_match.group(2) or "")[:6]
        rest = fraction_match.group(3) or ""
        candidate = fraction_match.group(1) + (f".{fraction}" if fraction else "") + rest
    try:
        parsed = dt.datetime.fromisoformat(candidate)
    except ValueError:
        return normalize_key(text)
    if parsed.tzinfo is None:
        # EvtxECmd writes FILETIME-derived UTC without a timezone suffix.
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    try:
        return parsed.astimezone(dt.timezone.utc).strftime("%Y%m%dT%H%M%S.%f")
    except OverflowError:
        return normalize_key(text)


def evtx_event_data_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for key, value in row.items():
        if value is None or isinstance(value, (dict, list, tuple, set)):
            continue
        field_name = evtx_event_data_field_name(str(key))
        if not field_name:
            continue
        normalized_name = normalize_key(field_name).replace(" ", "_")
        if not normalized_name:
            continue
        fields[f"event_data:{normalized_name}"] = normalize_field_value(value)
    return fields


def evtx_event_data_field_name(key: str) -> str:
    key_lower = key.lower()
    parts = key.split(".")
    for index, part in enumerate(parts[:-1]):
        if part.lower() in EVTX_EVENT_DATA_PREFIXES:
            return parts[index + 1]
    for marker in EVTX_EVENT_DATA_KEY_MARKERS:
        position = key_lower.find(marker)
        if position >= 0:
            return key[position + len(marker):].split(".", 1)[0]
    return ""


def compare_record_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    rapid_index, reference_index = field_indexes(rapid_dataset, reference_dataset, "record_field_index")
    common_key_variants, pairs = common_record_pairs(rapid_index, reference_index, ("event_record_id",))
    return {
        "mode": "evtx-record-field-diff",
        "rapid_indexed_record_count": len(rapid_index),
        "reference_indexed_record_count": len(reference_index),
        "common_record_count": len(pairs),
        "common_record_key_variant_count": len(common_key_variants),
        **diff_common_fields(
            pairs,
            key_name="record_key",
            row_limit=MAX_RECORD_FIELD_DIFF_ROWS,
            index_truncated=rapid_index.truncated or reference_index.truncated,
        ),
    }
