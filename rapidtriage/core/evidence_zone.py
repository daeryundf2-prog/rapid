"""Which zone the time of one record field is in, for every reader after the parser.

A value that carries its own offset is an instant and needs no zone. For offset-free text the
zone comes from the record's ``timestamp_timezone`` label or from the field's declaration in
:data:`~rapidtriage.core.timeline.field_map.TIMELINE_FIELD_MAP`, so a listing, a search, a rule and
the timeline read one record the same way, also in outputs written before the row carried a label.
"""

from __future__ import annotations

from collections.abc import Mapping

from .filetime import LOCAL_TIMEZONE_LABELS, UNDECLARED_WALL_CLOCK_TIMEZONE

__all__ = ["field_time_zone"]
_FILE_ROW_TIMES = ("modified_at", "created_at", "accessed_at", "changed_at")


def field_time_zone(artifact_type: str, details: Mapping[str, object], key: str) -> str | None:
    """Zone label of the offset-free time ``details[key]``; ``None`` when nothing states one.

    ``<key>_timezone`` names the zone of its own field, ``fs_timezone`` that of the times of a file row,
    ``timestamp_timezone`` also that of a
    field repeating the ``timestamp`` text. Another field takes its declaration, else an
    undetermined label of the row. A ``timestamp`` without a label takes the zone of the
    declared field it repeats.
    """
    # WHY: the artifact parsers import the triage rules, and the timeline package imports the parsers.
    from .timeline.field_map import TIMELINE_FIELD_MAP, field_timezone

    named = details.get(f"{key}_timezone")
    if isinstance(named, str) and named.strip():
        return named.strip()
    if key.startswith("fs_") or key in _FILE_ROW_TIMES and "fs_timezone" in details:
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
    if key.endswith("_local_at"):
        # WHY: format: the field name states the wall clock of the examined computer, whose zone the record does not give.
        return UNDECLARED_WALL_CLOCK_TIMEZONE
    return label if label in LOCAL_TIMEZONE_LABELS else None
