"""Events declared by the details of one artifact row."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence

from ..files.recorded_times import is_copy_time
from ..filetime import (
    event_timestamp_utc_ticks,
    filetime_to_iso_7,
    is_date_only,
    precise_time_value,
)
from .context import (
    TIMESTAMP_LIKE_KEY_RE,
    collect_scalar_context,
    collect_selected_context,
)
from .field_map import (
    EVENTLOG_TYPES,
    TIMELINE_EXCLUDED_TYPES,
    TIMELINE_FIELD_MAP,
    TimelineField,
    field_timezone,
)
from .stats import TimelineStats
from .times import _instant_key, _time_basis, normalize_event_time

# Record identity used for dedupe: first present field wins.
RECORD_IDENTITY_FIELDS: tuple[str, ...] = (
    "record_id",
    "cell_offset",
    "entry_offset",
    "value_cell_offset",
    "registry_value_path",
    "key_path",
    "target_path",
    "executable_path",
    "url",
    "rowid",
    "entry_name",
    "mft_record_reference",
)
# WHY: these rows are the source records themselves, while their path or row number repeats within one timestamp:
# one SRUM interval holds a row per user and interface, and a row number is unique only within its SQLite table.
ROW_RECORD_TYPES = frozenset({"srum-network-usage", "srum-app-resource-usage", "notification-row-candidate", "browser-download"})
UNREAD_TIMESTAMP_STATUSES = frozenset({"unparsed", "day-month-order-unrecorded", "epoch-unrecorded", "zero-is-unset"})
LABEL_ALIAS_PREFIXES: tuple[str, ...] = ("lnk-",)


def _record_identity(details: Mapping[str, object], *, row_only: bool = False) -> str:
    table, row_id = details.get("source_table"), details.get("source_row_id")
    if table and row_id not in (None, ""):
        return "source=" + json.dumps((table, str(row_id)))
    if row_only:
        return ""
    for key in RECORD_IDENTITY_FIELDS:
        value = details.get(key)
        if value not in (None, "", []):
            return f"{key}={value}"
    return ""


def canonical_label(label: str, artifact_type: str = "") -> str:
    """One spelling per label family: ``last-arrival-at`` -> ``last-arrival``,
    ``cookie-created`` (browser-cookie) -> ``created``, ``lnk-target-accessed``
    -> ``target-accessed``. Numbered labels (``run-1``) are kept."""
    text = normalize_kind_label(label)
    if text.endswith("-at") and len(text) > 3:
        text = text[:-3]
    for prefix in LABEL_ALIAS_PREFIXES:
        if text.startswith(prefix) and len(text) > len(prefix):
            text = text[len(prefix) :]
            break
    nouns = {part for part in artifact_type.split("-") if len(part) > 2}
    head, _, rest = text.partition("-")
    # "file-date" (p2p-shared-file) keeps its head: a bare "date" names no event.
    if rest and head in nouns and not rest.isdigit() and rest != "date" and text != "quarantine-added":
        text = rest
    return text or "observed"


def _time_identity(value: object, timezone: object) -> tuple[str, str] | None:
    """``(basis, instant)`` of a raw evidence time as the timeline stores it:
    UTC ticks when the offset is known, wall-clock ticks on the value's own
    label when it is an offset-free local time. ``None`` when unparseable."""
    normalized = normalize_event_time(value, stats=None, event_type="", field_path="", timezone=str(timezone or ""))
    if normalized is None:
        return None
    text, label, _source_timezone = normalized
    return _time_basis(label, date_only=is_date_only(value)), _instant_key(text)


def _same_instant(events: Sequence[dict[str, object]], value: object, timezone: object) -> dict[str, object] | None:
    identity = _time_identity(value, timezone)
    if identity is None:
        return None
    return next((event for event in events if _time_identity(event["timestamp"], event.get("timezone")) == identity), None)


def _repeated_field_timezone(field_rows: Sequence[dict[str, object]], value: object) -> str | None:
    """Zone for a row time that declares none: the text of a mapped field of the
    row repeated verbatim is that field's value, so it takes the field's zone
    (instead of no declared zone). ``None`` when no field, or fields of two zones, match."""
    text = str(value).strip() if isinstance(value, str) else ""
    zones = {str(row.get("timezone") or "") for row in field_rows if text and str(row["timestamp"]).strip() == text}
    return zones.pop() if len(zones) == 1 else None


def iter_artifact_detail_events(
    artifact_type: str,
    details: Mapping[str, object],
    *,
    stats: TimelineStats | None = None,
) -> Iterable[dict[str, object]]:
    if artifact_type in TIMELINE_EXCLUDED_TYPES:
        if stats is not None:
            stats.excluded_types[artifact_type] += 1
        return
    if artifact_type in EVENTLOG_TYPES:
        event = eventlog_detail_event(artifact_type, details)
        if event is not None:
            yield event
        return
    if details.get("timestamp") and details.get("timestamp_status") in UNREAD_TIMESTAMP_STATUSES:
        # WHY: the export reader found no certain timestamp in this cell; its text must not be read again by looser formats.
        if stats is not None:
            stats.unparseable[f"{artifact_type}.details.timestamp"] += 1
        details = {**details, "timestamp": ""}
    fields = TIMELINE_FIELD_MAP.get(artifact_type)
    explicit = explicit_row_timestamp(details)
    if fields is None and explicit is None and not details.get("timeline_events"):
        if stats is not None and any(TIMESTAMP_LIKE_KEY_RE.search(str(key)) for key in details):
            stats.unmapped_types[artifact_type] += 1
        return
    base_context = collect_scalar_context(details, skip_keys=set())
    mapped: list[dict[str, object]] = []
    for field in fields or ():
        if explicit is not None and field.path == "timestamp":
            continue
        for value, element, element_identity, label in _resolve_field(details, field):
            canonical = canonical_label(label, artifact_type)
            if field.scope == "inventory":
                mapped.append(
                    {
                        "timestamp": value,
                        "timestamp_kind": canonical,
                        "timezone": field_timezone(field, details),
                        "event_type": field.event_type or f"artifact-{artifact_type}-{canonical}",
                        "field_path": f"details.{field.path}",
                        "element_identity": "",
                        "scope": "inventory",
                        "context": {},
                    }
                )
                continue
            if field.scope == "key":
                # One registry key LastWrite shared by every value of the key.
                key_name = str(details.get("source_key") or details.get("key_path") or details.get("source_key_path") or "key")
                mapped.append(
                    {
                        "timestamp": value,
                        "timestamp_kind": canonical,
                        "timezone": field_timezone(field, details),
                        "event_type": field.event_type or f"artifact-{artifact_type}-{canonical}",
                        "field_path": f"details.{field.path}",
                        "identity": f"key={key_name}",
                        "element_identity": "",
                        "scope": "key",
                        "context": collect_selected_context(details, ("source_key", "key_path", "source_path", "user", "sid")),
                    }
                )
                continue
            context = base_context if element is None else collect_scalar_context(element, skip_keys=set())
            mapped.append(
                {
                    "timestamp": value,
                    "timestamp_kind": canonical,
                    "timezone": field_timezone(field, details),
                    "event_type": field.event_type or f"artifact-{artifact_type}-{canonical}",
                    "field_path": f"details.{field.path}",
                    "element_identity": element_identity,
                    "context": context,
                }
            )
    row_events: list[dict[str, object]] = [
        entry for entry in mapped if entry.get("scope") not in ("key", "inventory") and not entry.get("element_identity")
    ]
    # Row times of the field map, before the row's own ``timestamp`` joins them.
    field_rows = list(row_events)
    if explicit is not None and any(
        (
            entry.get("scope") == "inventory"
            or (entry.get("scope") == "key" and entry["timestamp_kind"] == canonical_label(explicit[1], artifact_type))
        )
        and _same_instant([entry], explicit[0], explicit[2]) is not None
        for entry in mapped
    ):
        # Registry plugins can also publish the shared key time as the row timestamp.
        # Keep the shared scope when both fields describe the same event.
        explicit = None
    if explicit is not None:
        # Row-level contract (W5): ``timestamp`` + ``timestamp_kind`` (+ label /
        # timezone) declares an evidence time. When a mapped row-level field
        # holds the same instant, the explicit label joins that event instead
        # of re-emitting it (tracked by field and value). ``source_file_mtime``
        # is never read.
        value, kind, timezone = explicit
        kind = canonical_label(kind, artifact_type)
        declared = details.get("timestamp_timezone")
        if not (isinstance(declared, str) and declared):
            timezone = _repeated_field_timezone(field_rows, value) or timezone
        twin = _same_instant(row_events, value, timezone)
        if twin is not None:
            if kind != twin["timestamp_kind"]:
                twin.setdefault("extra_labels", []).append(kind)
        else:
            explicit_event = {
                "timestamp": value,
                "timestamp_kind": kind,
                "timezone": timezone,
                "event_type": f"artifact-{artifact_type}-{kind}",
                "field_path": "details.timestamp",
                "element_identity": "",
                "context": base_context,
            }
            mapped.insert(0, explicit_event)
            row_events.insert(0, explicit_event)
    # A key LastWrite equal to an entry time of the same row (BAM: the last
    # execution wrote the key) is that entry's event, labelled twice.
    for item in [entry for entry in mapped if entry.get("scope") == "key"]:
        twin = _same_instant(row_events, item["timestamp"], item.get("timezone"))
        if twin is not None:
            twin.setdefault("extra_labels", []).append(str(item["timestamp_kind"]))
            mapped.remove(item)
    for position, item in enumerate(details.get("timeline_events") or ()):
        # Row-level list contract (W2): [{timestamp, timestamp_kind|kind|label, ...}].
        if not isinstance(item, Mapping):
            continue
        kind = item.get("timestamp_kind") or item.get("kind") or item.get("label") or item.get("timestamp_label")
        if item.get("timestamp") in (None, "", 0) or not isinstance(kind, str) or not kind:
            continue
        label = canonical_label(kind, artifact_type)
        yield {
            "timestamp": item.get("timestamp"),
            "timestamp_kind": label,
            "timezone": str(
                item.get("timestamp_timezone") or item.get("timezone") or _repeated_field_timezone(field_rows, item.get("timestamp")) or ""
            ),
            "event_type": f"artifact-{artifact_type}-{label}",
            "field_path": f"details.timeline_events[{position}].timestamp",
            # Same record as the row: an item repeating a mapped field merges.
            "element_identity": "",
            "context": {**base_context, **collect_scalar_context(item, skip_keys={"timestamp"})},
        }
    yield from mapped


def explicit_row_timestamp(details: Mapping[str, object]) -> tuple[object, str, str] | None:
    """``(timestamp, kind, timezone)`` when a row declares its own evidence time
    (``timezone`` is ``""`` when the row declares no ``timestamp_timezone``)."""
    if is_copy_time(details, "timestamp"):
        return None  # WHY: evidence: the timestamp is that of the copy that was examined, no event of the evidence.
    value = precise_time_value(details, "timestamp", details.get("timestamp"))
    kind = details.get("timestamp_kind") or details.get("timestamp_label")
    if value in (None, "", 0) or not isinstance(kind, str) or not kind.strip():
        return None
    timezone = details.get("timestamp_timezone")
    return value, normalize_kind_label(kind), str(timezone) if isinstance(timezone, str) and timezone else ""


def normalize_kind_label(kind: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", kind.strip().lower()).strip("-") or "observed"


def _resolve_field(
    details: Mapping[str, object],
    field: TimelineField,
) -> Iterable[tuple[object, Mapping[str, object] | None, str, str]]:
    """Yield ``(value, list element or None, element identity, label)`` for a field path."""
    if "." not in field.path and not field.path.endswith(("[]", "[*]")):
        value = precise_time_value(details, field.path, details.get(field.path))
        if value not in (None, "", 0):
            yield value, None, "", field.label
        return

    parts = field.path.split(".")

    def walk(node: object, index: int, element: Mapping[str, object] | None, identity: str) -> Iterable[tuple]:
        if index == len(parts):
            if node not in (None, "", 0):
                yield node, element, identity, field.label
            return
        part = parts[index]
        if part.endswith("[*]"):
            name = part[:-3]
            values = node.get(name) if isinstance(node, Mapping) else None
            if isinstance(values, list):
                # ``<list>_100ns`` holds the 7-digit text of each element (Prefetch run slots).
                precise = node.get(f"{name}_100ns")
                if not isinstance(precise, list) or len(precise) != len(values):
                    precise = None
                for position, value in enumerate(values, start=1):
                    if value not in (None, "", 0):
                        if precise is not None:
                            value = precise_time_value({f"{name}_100ns": precise[position - 1]}, name, value)
                        # identity omits the position: the label carries it, so
                        # last_run_times[0] and run_time_1 dedupe to one event.
                        yield value, element, identity, f"{field.label}-{position}"
            return
        if part.endswith("[]"):
            items = node.get(part[:-2]) if isinstance(node, Mapping) else None
            if isinstance(items, list):
                for position, item in enumerate(items):
                    # WHY: a Safari download is a copy of a macos-quarantine-event row; its evidence is not History.db.
                    if isinstance(item, Mapping) and item.get("download_evidence") != "macos-quarantine":
                        # Each MFT time names one attribute type. Skip unrelated attributes before building their keys.
                        if part == "attributes[]" and parts[index + 1] not in item:
                            continue
                        item_identity = _record_identity(item, row_only=part == "downloads[]") or f"[{position}]"
                        yield from walk(item, index + 1, item, f"{identity}/{part[:-2]}:{item_identity}")
            return
        child = node.get(part) if isinstance(node, Mapping) else None
        if part == "timestamps" and isinstance(child, Mapping) and index + 2 == len(parts):
            # The native MFT reader keeps the last digit in a parallel FILETIME map.
            raw = node.get("timestamps_filetime")
            key = parts[-1]
            ticks = raw.get(key) if isinstance(raw, Mapping) else None
            if type(ticks) is int and ticks % 10:
                child = {**child, f"{key}_100ns": filetime_to_iso_7(ticks)}
        if index == len(parts) - 1:
            # A 100 ns sibling (``<field>_100ns``) of the same instant keeps the FILETIME ticks.
            child = precise_time_value(node, part, child)
        yield from walk(child, index + 1, element, identity)

    yield from walk(details, 0, None, "")


EVENTLOG_CONTEXT_KEYS: tuple[str, ...] = (
    "reportability",
    "record_id",
    "event_id",
    "event_category",
    "event_family",
    "channel",
    "provider_name",
    "computer",
    "user_name",
    "target_user_name",
    "subject_user_name",
    "logon_type",
    "source_ip",
    "destination_ip",
    "process_name",
    "command_line",
    "script_block_text",
    "service_name",
    "risk_score",
    "risk_flags",
    "rule",
)


def _eventlog_filetime_text(details: Mapping[str, object]) -> str | None:
    """The exact time carried by native EVTX FILETIME evidence, not a display refinement."""
    # WHY: legacy partial EVTX rows can display recovered BinXML text even when the
    # recorded FILETIME came from the header. Older detections retained the ticks
    # but not the native event's timestamp basis.
    has_filetime = details.get("timestamp_utc_basis") == "filetime" or (
        details.get("source_format") == "evtx" and details.get("parser") == "windows-eventlog-builtin-rulepack"
    )
    precise = details.get("timestamp_100ns")
    raw_ticks = details.get("timestamp_utc_ticks")
    if has_filetime and isinstance(precise, str) and type(raw_ticks) is int:
        ticks, basis = event_timestamp_utc_ticks(precise)
        if basis == "iso-offset" and ticks == raw_ticks:
            return precise
    return None


def eventlog_detail_event(artifact_type: str, details: Mapping[str, object]) -> dict[str, object] | None:
    time_field = "event_created_at" if details.get("event_created_at") else "timestamp"
    recorded = details.get(time_field)
    native_time = _eventlog_filetime_text(details)
    if native_time is not None:
        chosen = native_time
        time_field = "timestamp_100ns"
    elif recorded:
        chosen = precise_time_value(details, "timestamp", recorded)
        if chosen != recorded:
            time_field = "timestamp_100ns"
    else:
        chosen = details.get("timestamp_100ns")
        if event_timestamp_utc_ticks(chosen)[1] != "iso-offset":
            return None
        time_field = "timestamp_100ns"
    timestamp = str(chosen)
    category = str(details.get("event_category") or "event")
    family = str(details.get("event_family") or "")
    context = collect_selected_context(details, EVENTLOG_CONTEXT_KEYS)
    if not context.get("risk_score"):
        context.pop("risk_score", None)
    # Slack/inactive-chunk/outside-chunk recoveries are recovery candidates,
    # never normal events: own event type, state and source offset.
    record_state = str(details.get("evtx_record_state") or "")
    recovery_candidate = bool(record_state) and record_state != "live"
    if record_state:
        context["record_state"] = record_state
    if recovery_candidate:
        context["recovery_candidate"] = True
        if details.get("evtx_record_offset") not in (None, ""):
            context["record_offset"] = details.get("evtx_record_offset")
    if details.get("timestamp_utc_basis") == "iso-no-offset-assumed-utc":
        # WHY: the event is labelled UTC although its export format wrote no zone; the timeline says that this is assumed.
        context["timestamp_utc_basis"] = "iso-no-offset-assumed-utc"
    if artifact_type != "eventlog-event":
        event_type = "eventlog-detection"
    elif recovery_candidate:
        event_type = "eventlog-recovery-candidate"
    else:
        event_type = f"eventlog-{category}"
    field_path = f"details.{time_field}"
    identity = f"record_id={details.get('record_id')}" if details.get("record_id") not in (None, "") else ""
    if identity and recovery_candidate:
        identity = f"{identity}|state={record_state}|offset={details.get('evtx_record_offset')}"
    return {
        "timestamp": timestamp,
        "timestamp_kind": "event",
        "timezone": "UTC",
        "event_type": event_type,
        "field_path": field_path,
        "identity": identity,
        "context": {**context, **({"timeline_family": family or category} if (family or category) != context.get("event_family") else {})},
    }
