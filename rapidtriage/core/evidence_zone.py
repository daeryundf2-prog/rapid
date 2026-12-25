"""Which zone the time of one record field is in, for every reader after the parser.

A value that carries its own offset is an instant and needs no zone. For offset-free text the
zone comes from the record's ``timestamp_timezone`` label or from the field's declaration in
:data:`~rapidtriage.core.timeline.field_map.TIMELINE_FIELD_MAP`, so a listing, a search, a rule and
the timeline read one record the same way, also in outputs written before the row carried a label.
"""

from __future__ import annotations

from collections.abc import Mapping

from .filetime import LOCAL_TIMEZONE_LABELS, UNDECLARED_WALL_CLOCK_TIMEZONE

__all__ = ["declared_time_zones", "field_time_zone"]

# WHY: evidence time: ``timezone_status`` of a calendar row whose start / end text kept its local wall clock (artifacts/email_pst/calendar.py).
LOCAL_CALENDAR_STATUS = frozenset({"floating", "unconverted"})


def declared_time_zones() -> dict[str, dict[str, str | list[str]]]:
    """The declarations of the timeline's field map as the console reads them (``frontend/src/utils/declaredTimeZones.json``):
    artifact type -> field path -> zone, as a list when the row's ``timestamp_timezone`` label replaces it."""
    from .timeline.field_map import TIMELINE_FIELD_MAP

    return {
        artifact_type: {field.path: [field.timezone] if field.timezone_key else field.timezone for field in fields}
        for artifact_type, fields in TIMELINE_FIELD_MAP.items()
        if fields
    }


def field_time_zone(artifact_type: str, details: Mapping[str, object], key: str) -> str | None:
    """Zone label of the offset-free time ``details[key]``; ``None`` when nothing states one.

    ``<key>_timezone`` names the zone of its own field, ``timestamps_without_zone`` lists the fields
    whose text the parser found without an offset, ``timestamp_timezone`` also names the zone of a
    field repeating the ``timestamp`` text. Another field takes its declaration, else an
    undetermined label of the row. A ``timestamp`` without a label takes the zone of the
    declared field it repeats.
    """
    # WHY: the artifact parsers import the triage rules, and the timeline package imports the parsers.
    from .timeline.field_map import TIMELINE_FIELD_MAP, field_timezone

    named = details.get(f"{key}_timezone")
    if isinstance(named, str) and named.strip():
        return named.strip()
    without_zone = details.get("timestamps_without_zone")
    # WHY: evidence time: a ``*_local_at`` field (the local visit time of an Internet Explorer history row) is a local clock by its name.
    if (isinstance(without_zone, list) and key in without_zone) or key.endswith("_local_at"):
        return UNDECLARED_WALL_CLOCK_TIMEZONE
    if key.startswith("fs_"):
        zone = details.get("fs_timezone")
        return str(zone) if zone else None
    label = details.get("timestamp_timezone")
    label = label.strip() if isinstance(label, str) else ""
    own = details.get("timestamp")
    if label and details.get(key) == own:
        return label
    fields = TIMELINE_FIELD_MAP.get(artifact_type, ())
    zones = {field_timezone(field, details) for field in fields if field.path == key}
    if not zones and key == "timestamp":
        zones = {field_timezone(field, details) for field in fields if details.get(field.path) == own}
    if len(zones) == 1:
        return zones.pop() or UNDECLARED_WALL_CLOCK_TIMEZONE
    if key in ("start", "end") and details.get("timezone_status") in LOCAL_CALENDAR_STATUS:
        return UNDECLARED_WALL_CLOCK_TIMEZONE
    return label if label in LOCAL_TIMEZONE_LABELS else None
