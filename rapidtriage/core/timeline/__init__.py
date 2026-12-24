"""Unified timeline from files/docs/artifact outputs (parser-quality r1/r2).

Events come only from timestamps the evidence itself records, through the
explicit :data:`TIMELINE_FIELD_MAP` (``artifact_type -> [(field, label)]``).
Host times of an extracted copy (``files.json`` ``source_file_*``, artifact
``modified_at``/``timestamp`` taken from ``stat``) are acquisition-copy
times and never become events. Every event carries a semantic
``timestamp_kind`` label and ``timezone`` (storage is UTC; ``local-unknown``
values keep their wall-clock text without an offset, as does an offset-free
value whose source declares no zone). Wall clocks of undetermined zone sort
after the UTC instants, among themselves, and never bound an instant range.

Dedupe (r2): one event per ``(source record, timestamp)``. Label variants of
the same instant (``run``/``run-1``, ``created``/``cookie-created``,
``last-access``/``destlist-last-modified``, ``*-at``/plain, accessed ==
modified) collapse into one event whose ``labels`` lists every label.
Key-level registry times (ShimCache/UserAssist/BAM key LastWrite) are one
event per key, aggregate rows that only re-copy per-row times are not
emitted, and PE link/compile times (TimeDateStamp; reproducible-build
hashes) stay row fields. Values before 1980-01-01, the DOS-zero sentinel
1980-01-01T00:00:00 and values after the reference time (run start or
acquisition) + 1 day are excluded and counted, not dropped silently.

Adding a field is one line in :data:`TIMELINE_FIELD_MAP`. A path is a dotted
key path; ``name[]`` iterates a list of objects and ``name[*]`` a list of
timestamps (numbered labels: ``run-1`` ... ``run-8``).
"""

from __future__ import annotations

from .artifact_events import extract_artifact_events
from .builder import TimelineBuilder, event_types
from .detail_events import canonical_label, iter_artifact_detail_events
from .field_map import TIMELINE_EXCLUDED_TYPES, TIMELINE_FIELD_MAP
from .file_events import extract_file_events
from .inputs import TimelineError
from .report import (
    ActivityCounts,
    build_timeline_report,
    write_timeline_report,
    write_timeline_result,
)
from .run import run_timeline
from .spool import EventSpool
from .stats import TimelineStats
from .times import event_sort_key, event_utc_ticks, normalize_event_time

__all__ = [
    "TIMELINE_EXCLUDED_TYPES",
    "TIMELINE_FIELD_MAP",
    "ActivityCounts",
    "EventSpool",
    "TimelineBuilder",
    "TimelineError",
    "TimelineStats",
    "build_timeline_report",
    "canonical_label",
    "event_sort_key",
    "event_types",
    "event_utc_ticks",
    "extract_artifact_events",
    "extract_file_events",
    "iter_artifact_detail_events",
    "normalize_event_time",
    "run_timeline",
    "write_timeline_report",
    "write_timeline_result",
]
