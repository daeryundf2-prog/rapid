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
from .limits import MAX_FIELD_MISMATCH_SAMPLES, MAX_RECORD_FIELD_DIFF_ROWS
from .normalize import first_value, normalize_field_value, normalize_key


def record_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_RECORD_FIELD_DIFF_ROWS]:
        record_keys = evtx_record_key_variants(row)
        if not record_keys:
            continue
        fields: dict[str, str] = {}
        for canonical, aliases in EVTX_FIELD_ALIASES.items():
            value = first_value(row, aliases)
            if value is not None and str(value).strip():
                fields[canonical] = normalize_field_value(value)
        if fields.get("event_created_at"):
            # Compare timestamp semantics, not per-tool text formatting.
            fields["event_created_at"] = evtx_timestamp_identity(fields["event_created_at"])
        fields.update(evtx_event_data_fields(row))
        if fields:
            for key in record_keys:
                index.setdefault(key, fields)
    return index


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
    return parsed.astimezone(dt.timezone.utc).strftime("%Y%m%dT%H%M%S.%f")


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
    rapid_index = rapid_dataset.get("record_field_index") if isinstance(rapid_dataset.get("record_field_index"), Mapping) else {}
    reference_index = (
        reference_dataset.get("record_field_index")
        if isinstance(reference_dataset.get("record_field_index"), Mapping)
        else {}
    )
    common_key_variants = sorted(set(rapid_index) & set(reference_index))
    common_keys: list[str] = []
    seen_record_ids: set[str] = set()
    for key in common_key_variants:
        rapid_fields = rapid_index.get(key) if isinstance(rapid_index.get(key), Mapping) else {}
        reference_fields = reference_index.get(key) if isinstance(reference_index.get(key), Mapping) else {}
        record_id = str(rapid_fields.get("event_record_id") or reference_fields.get("event_record_id") or key)
        if record_id in seen_record_ids:
            continue
        seen_record_ids.add(record_id)
        common_keys.append(key)
    compared_field_count = 0
    mismatch_count = 0
    missing_common_field_count = 0
    mismatch_samples: list[dict[str, object]] = []
    for key in common_keys[:MAX_RECORD_FIELD_DIFF_ROWS]:
        rapid_fields = rapid_index.get(key) if isinstance(rapid_index.get(key), Mapping) else {}
        reference_fields = reference_index.get(key) if isinstance(reference_index.get(key), Mapping) else {}
        field_names = sorted(set(rapid_fields) | set(reference_fields))
        for field_name in field_names:
            rapid_value = str(rapid_fields.get(field_name) or "")
            reference_value = str(reference_fields.get(field_name) or "")
            if not rapid_value or not reference_value:
                missing_common_field_count += 1
                if len(mismatch_samples) < MAX_FIELD_MISMATCH_SAMPLES:
                    mismatch_samples.append(
                        {
                            "record_key": key,
                            "field": field_name,
                            "rapid_value": rapid_value,
                            "reference_value": reference_value,
                            "status": "missing-field",
                        }
                    )
                continue
            compared_field_count += 1
            if rapid_value != reference_value:
                mismatch_count += 1
                if len(mismatch_samples) < MAX_FIELD_MISMATCH_SAMPLES:
                    mismatch_samples.append(
                        {
                            "record_key": key,
                            "field": field_name,
                            "rapid_value": rapid_value,
                            "reference_value": reference_value,
                            "status": "mismatch",
                        }
                    )
    match_count = max(compared_field_count - mismatch_count, 0)
    field_match_ratio = round(match_count / compared_field_count, 4) if compared_field_count else 0.0
    return {
        "mode": "evtx-record-field-diff",
        "rapid_indexed_record_count": len(rapid_index),
        "reference_indexed_record_count": len(reference_index),
        "common_record_count": len(common_keys),
        "common_record_key_variant_count": len(common_key_variants),
        "compared_field_count": compared_field_count,
        "field_match_count": match_count,
        "mismatch_count": mismatch_count,
        "missing_common_field_count": missing_common_field_count,
        "field_match_ratio": field_match_ratio,
        "compared_canonical_fields": sorted(
            {
                field
                for key in common_keys[:MAX_RECORD_FIELD_DIFF_ROWS]
                for row in (rapid_index.get(key), reference_index.get(key))
                if isinstance(row, Mapping)
                for field in row
            }
        )[:500],
        "mismatch_samples": mismatch_samples,
        "truncated": len(common_keys) > MAX_RECORD_FIELD_DIFF_ROWS,
    }
