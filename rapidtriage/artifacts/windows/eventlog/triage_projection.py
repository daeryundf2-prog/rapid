"""Bounded triage form of event rows and recovery password masking."""

from __future__ import annotations

import dataclasses
import json
import re
from collections import Counter
from collections.abc import Mapping

from ....core.artifact_profiles import cap_list_field
from ....core.models import ArtifactRecord
from ..._shared import counter_items
from ..antiforensics import redact_recovery_passwords, redact_recovery_passwords_in
from .constants import (
    EVENTLOG_PAYLOAD_EVENT_DATA_KEYS,
    EVENTLOG_PAYLOAD_PIVOT_KEYS,
    EVENTLOG_RECORD_DETAIL_TRIAGE,
    EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS,
    EVENTLOG_TRIAGE_IDENTITY_KEYS,
    EVENTLOG_TRIAGE_OMITTED_BLOCKS,
    EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
    EVENTLOG_TRIAGE_PIVOT_KEYS,
    EVENTLOG_TRIAGE_PROJECTION_VERSION,
    EVENTLOG_TRIAGE_STRING_MAX_CHARS,
    EVENTLOG_TRIAGE_STRING_MAX_ITEMS,
    EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
    EVTX_CHUNK_SIZE,
    EVTX_FILE_HEADER_SIZE,
    EVTX_NATIVE_PARSER,
)
from .values import int_text

_TRIAGE_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _bounded_text(value: object, limit: int = EVENTLOG_TRIAGE_TEXT_MAX_CHARS) -> tuple[str, bool]:
    """Triage preview text: C0 control bytes (undecoded BinXML tokens) removed, then cut to ``limit``."""
    text = _TRIAGE_CONTROL_CHARS_RE.sub("", str(value or ""))
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def _bounded_event_data(data: Mapping[str, object]) -> tuple[dict[str, object], bool, list[str]]:
    """Bounded EventData: ``(fields, truncated, truncated_field_names)``.

    Payload fields (``EVENTLOG_PAYLOAD_EVENT_DATA_KEYS``) keep up to
    ``EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS``; other values are cut to the preview cap.
    """
    bounded: dict[str, object] = {}
    truncated = len(data) > EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS
    cut_fields: list[str] = []
    for key in list(data)[:EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS]:
        value = data[key]
        if isinstance(value, (Mapping, list)):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        if isinstance(value, str):
            limit = (
                EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS
                if str(key).lower() in EVENTLOG_PAYLOAD_EVENT_DATA_KEYS
                else EVENTLOG_TRIAGE_TEXT_MAX_CHARS
            )
            value, cut = _bounded_text(value, limit)
            if cut:
                truncated = True
                cut_fields.append(str(key))
        bounded[str(key)] = value
    return bounded, truncated, cut_fields


def _native_event_data_values(binxml: Mapping[str, object]) -> list[str]:
    """Template substitution values outside Event/System (unnamed EventData)."""
    values: list[str] = []
    for item in binxml.get("value_fields") or []:
        if not isinstance(item, Mapping):
            continue
        if str(item.get("element_path") or "").startswith("Event/System"):
            continue
        text = str(item.get("text") or "")
        if text:
            values.append(text)
    return values


def triage_eventlog_details(details: Mapping[str, object]) -> dict[str, object]:
    """Compact per-event projection (``record_detail="triage"``).

    Keeps identity, pivots (non-empty only), the rendered message and
    EventData values (bounded), the native record locator, and short
    validation status codes; per-event validation/report boilerplate and
    per-file context are omitted (``record_projection`` lists them).
    """
    slim: dict[str, object] = {key: details[key] for key in EVENTLOG_TRIAGE_IDENTITY_KEYS if key in details}
    for key in EVENTLOG_TRIAGE_PIVOT_KEYS:
        value = details.get(key)
        if value not in (None, "", [], {}):
            slim[key] = value
    for key, value in list(slim.items()):
        # Partially decoded native fields can carry kilobytes of garbage; payload pivots
        # (command lines, script blocks, service image paths) keep up to the payload cap.
        limit = EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS if key in EVENTLOG_PAYLOAD_PIVOT_KEYS else EVENTLOG_TRIAGE_TEXT_MAX_CHARS
        if isinstance(value, str) and len(value) > limit:
            slim[key] = value[:limit]
            slim[f"{key}_truncated"] = True
    raw_preview = str(details.get("raw_preview") or "")
    command_line = str(details.get("command_line") or "")
    if command_line and command_line != raw_preview:
        slim["command_line"], command_line_cut = _bounded_text(command_line, EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS)
        if command_line_cut:
            slim["command_line_truncated"] = True
    rule = details.get("rule")
    if isinstance(rule, Mapping) and (rule.get("title") or rule.get("id")):
        slim["rule"] = dict(rule)
    message, cut = _bounded_text(details.get("event_message") or "")
    if message:
        slim["event_message"] = message
        if cut:
            slim["event_message_truncated"] = True
    items = details.get("event_data_items")
    if isinstance(items, list) and items:
        # Duplicate Data names: the ordered (name, value) list keeps every element.
        slim["event_data_items"] = [
            {"name": str(item.get("name") or ""), "value": _bounded_text(item.get("value") or "")[0]}
            for item in items
            if isinstance(item, Mapping)
        ]
        cap_list_field(slim, "event_data_items", EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS)
    is_native = details.get("parser") == EVTX_NATIVE_PARSER
    event_data: Mapping[str, object] = {}
    if is_native:
        named = details.get("binxml_event_data_fields")
        event_data = named if isinstance(named, Mapping) else {}
    else:
        raw = details.get("data")
        event_data = raw if isinstance(raw, Mapping) else {}
    if event_data:
        bounded, truncated, cut_fields = _bounded_event_data(event_data)
        slim["event_data"] = bounded
        if truncated:
            slim["event_data_truncated"] = True
        if cut_fields:
            slim["event_data_truncated_fields"] = cut_fields
    elif is_native:
        binxml = details.get("evtx_binxml") if isinstance(details.get("evtx_binxml"), Mapping) else {}
        values = _native_event_data_values(binxml)
        if values:
            slim["event_data_values"] = [_bounded_text(value)[0] for value in values]
            cap_list_field(slim, "event_data_values", EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS)
        else:
            strings = [str(item) for item in details.get("extracted_strings") or [] if str(item)]
            if strings:
                slim["extracted_strings"] = [_bounded_text(item, EVENTLOG_TRIAGE_STRING_MAX_CHARS)[0] for item in strings]
                cap_list_field(slim, "extracted_strings", EVENTLOG_TRIAGE_STRING_MAX_ITEMS)
    if is_native:
        integrity = details.get("evtx_record_integrity") if isinstance(details.get("evtx_record_integrity"), Mapping) else {}
        sequence = details.get("evtx_record_sequence") if isinstance(details.get("evtx_record_sequence"), Mapping) else {}
        indicators = details.get("native_indicators") if isinstance(details.get("native_indicators"), Mapping) else {}
        chunk_context = details.get("evtx_chunk_context") if isinstance(details.get("evtx_chunk_context"), Mapping) else {}
        report_grade = (
            details.get("evtx_report_grade_assessment")
            if isinstance(details.get("evtx_report_grade_assessment"), Mapping)
            else {}
        )
        chunk_offset = int_text(chunk_context.get("chunk_offset"))
        slim["evtx_integrity_status"] = (
            "trailing-size-valid" if integrity.get("trailing_size_valid") else "trailing-size-unverified"
        )
        slim["evtx_sequence_status"] = str(sequence.get("status") or "unknown")
        slim["evtx_channel_hint_source"] = str(indicators.get("channel_hint_source") or "unknown")
        slim["evtx_chunk_boundary_status"] = str(chunk_context.get("chunk_boundary_status") or "unknown")
        slim["evtx_report_grade_status"] = str(report_grade.get("status") or "unknown")
        if chunk_offset is not None and chunk_offset >= EVTX_FILE_HEADER_SIZE:
            slim["evtx_chunk_index"] = (chunk_offset - EVTX_FILE_HEADER_SIZE) // EVTX_CHUNK_SIZE
    slim["record_projection"] = _triage_record_projection()
    return slim


def _triage_record_projection() -> dict[str, object]:
    return {
        "profile_version": EVENTLOG_TRIAGE_PROJECTION_VERSION,
        "record_detail": EVENTLOG_RECORD_DETAIL_TRIAGE,
        "omitted_blocks": list(EVENTLOG_TRIAGE_OMITTED_BLOCKS),
        "full_detail_option": "collector option record_detail=full",
        "per_file_context_row": "eventlog-file",
    }


def count_triage_truncation(counter: Counter[str], details: Mapping[str, object]) -> None:
    """Per-file tally of triage text cuts (rows, payload rows, field names)."""
    cut_keys = [key for key, value in details.items() if key.endswith("_truncated") and value is True]
    if not cut_keys:
        return
    counter["__rows__"] += 1
    fields = [str(name) for name in details.get("event_data_truncated_fields") or []]
    payload = any(name.lower() in EVENTLOG_PAYLOAD_EVENT_DATA_KEYS for name in fields) or any(
        key.removesuffix("_truncated") in EVENTLOG_PAYLOAD_PIVOT_KEYS for key in cut_keys
    )
    if payload:
        counter["__payload_rows__"] += 1
    for key in cut_keys:
        if key == "event_data_truncated" and fields:
            continue
        counter[key.removesuffix("_truncated")] += 1
    for name in fields:
        counter[f"event_data.{name}"] += 1


def triage_truncation_fields(counter: Counter[str] | None) -> dict[str, object]:
    """``eventlog-file`` row keys disclosing triage text truncation for that file."""
    counter = counter or Counter()
    fields = Counter({key: value for key, value in counter.items() if not key.startswith("__")})
    return {
        "text_truncated_rows": counter["__rows__"],
        "payload_truncated_rows": counter["__payload_rows__"],
        "text_truncated_field_counts": counter_items(fields),
        "triage_text_limits": {
            "preview_max_chars": EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
            "payload_max_chars": EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
        },
    }


def triage_eventlog_detection_details(details: Mapping[str, object]) -> dict[str, object]:
    """Detection rows keep every populated field; empty pivot strings are dropped."""
    return {key: value for key, value in details.items() if value != ""}


def redact_record_secrets(record: ArtifactRecord, *, native: object = None) -> ArtifactRecord:
    """``record`` with checksum-valid BitLocker recovery passwords masked in every string field.

    ``native`` (``rapidcore_native``, opt-in EVTX engine) walks the row in Rust; every
    string that could hold a recovery password still goes through the Python
    ``redact_recovery_passwords``, so the result is identical.
    """
    if native is not None:
        details = native.redact_recovery_passwords_in(record.details, redact_recovery_passwords, redact_recovery_passwords_in)
    else:
        details = redact_recovery_passwords_in(record.details)
    if details is record.details:
        return record
    return dataclasses.replace(record, details=details)


def native_triage_projector(native: object) -> object:
    """``rapidcore_native.EventlogTriageProjector`` for ``triage_eventlog_details`` (Rust EVTX engine).

    ``project(details)`` returns the same dict, or ``None`` when the Python
    function must run. ``None`` without the native module.
    """
    if native is None:
        return None
    return native.EventlogTriageProjector(  # type: ignore[attr-defined]
        identity_keys=EVENTLOG_TRIAGE_IDENTITY_KEYS,
        pivot_keys=EVENTLOG_TRIAGE_PIVOT_KEYS,
        payload_pivot_keys=EVENTLOG_PAYLOAD_PIVOT_KEYS,
        payload_event_data_keys=EVENTLOG_PAYLOAD_EVENT_DATA_KEYS,
        text_max_chars=EVENTLOG_TRIAGE_TEXT_MAX_CHARS,
        payload_max_chars=EVENTLOG_TRIAGE_PAYLOAD_MAX_CHARS,
        event_data_max_items=EVENTLOG_TRIAGE_EVENT_DATA_MAX_ITEMS,
        string_max_items=EVENTLOG_TRIAGE_STRING_MAX_ITEMS,
        string_max_chars=EVENTLOG_TRIAGE_STRING_MAX_CHARS,
        file_header_size=EVTX_FILE_HEADER_SIZE,
        chunk_size=EVTX_CHUNK_SIZE,
        native_parser=EVTX_NATIVE_PARSER,
        record_projection=_triage_record_projection(),
        int_text=int_text,
    )


def triage_eventlog_record(record: ArtifactRecord, *, projector: object = None) -> ArtifactRecord:
    """Triage form of an event/detection row; ``projector`` from ``native_triage_projector``."""
    details = record.details if isinstance(record.details, Mapping) else {}
    if record.artifact_type == "eventlog-event":
        slim = projector.project(details) if projector is not None else None  # type: ignore[attr-defined]
        if slim is None:
            slim = triage_eventlog_details(details)
    elif record.artifact_type == "eventlog-detection":
        slim = triage_eventlog_detection_details(details)
    else:
        return record
    return ArtifactRecord(
        provider=record.provider,
        artifact_type=record.artifact_type,
        path=record.path,
        supported=record.supported,
        details=slim,
    )
