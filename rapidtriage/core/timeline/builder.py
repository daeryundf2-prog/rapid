"""Event collection: one event per source record, time basis and timestamp."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Mapping
from hashlib import blake2b

from ..provider_progress import stage_cancelled
from .field_map import EVENTLOG_TYPES
from .spool import EventSpool
from .stats import TimelineStats
from .times import _instant_key, _time_basis

STAGE_CHECK_EVENTS = 1_000
"""Events or rows handled between two cancel checks of the timeline stage."""
ALSO_IN_ROW_FIELDS = ("output", "row_index", "input_file")
"""Source-record fields that name the artifact row an ``also_in`` entry stands for."""


class TimelineBuilder:
    """Collects events: one event per ``(source record, time basis, timestamp)``.

    A second event of the same record and instant (a label variant such as
    ``run``/``run-1``, ``created``/``cookie-created``, accessed == modified,
    or the same URL's ``last-visited``/``visited``) is merged into the first:
    its label joins ``labels`` and, when it came from another artifact row,
    the row is listed in ``details.also_in``. An ``eventlog-detection`` for
    the same record/time as its ``eventlog-event`` is merged into that event
    (``details.detections``) instead of becoming a second event. An offset-free
    local wall clock never merges with a UTC instant, nor a recorded day with a
    clock at its midnight: equal digits do not show that the two times coincide.
    """

    MAX_ALSO_IN = 5
    # Rows one key LastWrite stands for, listed on its event (all are counted).
    MAX_KEY_ROWS = 1000

    def __init__(self, stats: TimelineStats, spool: EventSpool | None = None) -> None:
        self.stats = stats
        self.spool = EventSpool() if spool is None else spool
        # WHY: the summary format lists equal counts in first-seen order (Counter.most_common); the extraction
        # feeding ``extend`` counts the same fields, and its counts of one input come before the merges here.
        self._label_merges: Counter[str] = Counter()
        self._key_level_collapsed: Counter[str] = Counter()

    def extend(self, events: Iterable[dict[str, object]]) -> None:
        """Add ``events``; a cancelled run stage stops after the current batch and keeps what was added."""
        for index, event in enumerate(events, start=1):
            self._add(event)
            if index % STAGE_CHECK_EVENTS == 0 and stage_cancelled():
                break
        self.stats.label_merges.update(self._label_merges)
        self.stats.key_level_collapsed.update(self._key_level_collapsed)
        self._label_merges.clear()
        self._key_level_collapsed.clear()

    def _add(self, event: dict[str, object]) -> None:
        record_key = event.pop("record_key", None)
        scope = event.pop("_scope", "row")
        key_row = event.pop("_key_row", None)
        if not record_key:
            self.spool.append(event)
            return
        details = event.get("details")
        basis = _time_basis(event.get("timezone"))
        if isinstance(details, Mapping) and details.get("time_precision") == "date":
            basis += " date"
        key = _event_key(str(record_key), basis, _instant_key(event.get("timestamp")))
        existing = self.spool.find(key)
        if existing is None:
            self.spool.append(event, key)
            if scope == "key" and key_row is not None and isinstance(details, dict):
                details["key_rows"] = [key_row]
                details["key_row_count"] = 1
            return
        existing_details = existing.get("details") if isinstance(existing.get("details"), dict) else None
        if scope == "key" and key_row is not None and existing_details is not None and "key_rows" in existing_details:
            # Every value row sharing the key time stays reachable from the one key event.
            existing_details["key_row_count"] = int(existing_details.get("key_row_count") or 0) + 1
            key_rows = existing_details["key_rows"]
            if isinstance(key_rows, list) and len(key_rows) < self.MAX_KEY_ROWS:
                key_rows.append(key_row)
            else:
                existing_details["key_rows_truncated"] = True
        if _merge_eventlog_detection(existing, event):
            self.stats.merged_detections += 1
            return
        event_type = str(event.get("event_type"))
        if scope == "key":
            self._key_level_collapsed[event_type] += 1
        incoming_label = str(event.get("timestamp_kind") or "")
        labels = _event_labels(existing)
        new_labels = [label for label in _event_labels(event) if label not in labels]
        if new_labels:
            existing["labels"] = [*labels, *new_labels]
            self._label_merges[event_type] += 1
        elif scope != "key":
            self.stats.duplicates[event_type] += 1
        incoming_details = event.get("details") if isinstance(event.get("details"), Mapping) else {}
        if existing_details is not None and scope != "key":
            existing_record = existing_details.get("source_record")
            incoming_record = incoming_details.get("source_record")
            if isinstance(incoming_record, Mapping) and incoming_record != existing_record:
                row_ref = {k: v for k, v in incoming_record.items() if k in ALSO_IN_ROW_FIELDS}
                also_in = existing_details.setdefault("also_in", [])
                # WHY: Record format: one row gives two events at the same instant (created == modified); the row
                # is listed and counted once.
                if row_ref and isinstance(also_in, list) and any(
                    isinstance(entry, Mapping) and {k: entry.get(k) for k in row_ref} == row_ref for entry in also_in
                ):
                    return
                if isinstance(also_in, list) and len(also_in) < self.MAX_ALSO_IN:
                    also_in.append(
                        {
                            "artifact_type": incoming_details.get("artifact_type"),
                            "label": incoming_label,
                            **row_ref,
                        }
                    )
                else:
                    existing_details["also_in_truncated"] = True
                existing_details["also_in_count"] = int(existing_details.get("also_in_count") or 0) + 1
                self.stats.cross_record_merges += 1

    def events(self) -> list[dict[str, object]]:
        return self.spool.in_added_order()


def _event_key(*parts: str) -> bytes:
    return blake2b(json.dumps(parts).encode("ascii"), digest_size=16).digest()


def _event_labels(event: Mapping[str, object]) -> list[str]:
    labels = event.get("labels")
    if isinstance(labels, list) and labels:
        return [str(label) for label in labels]
    kind = str(event.get("timestamp_kind") or "")
    return [kind] if kind else []


def event_types(event: Mapping[str, object]) -> tuple[str, ...]:
    """Every type the event stands for: its own, and that of each time kind merged into it
    (``file-created`` labelled ``modified`` too is also the ``file-modified`` event of that instant)."""
    own = str(event.get("event_type") or "")
    kind = str(event.get("timestamp_kind") or "")
    if not kind or not own.endswith(f"-{kind}"):
        return (own,)
    base = own[: -len(kind)]
    return tuple(dict.fromkeys((own, *(base + label for label in _event_labels(event)))))


def _merge_eventlog_detection(existing: dict[str, object], incoming: dict[str, object]) -> bool:
    existing_details = existing.get("details") if isinstance(existing.get("details"), dict) else {}
    incoming_details = incoming.get("details") if isinstance(incoming.get("details"), dict) else {}
    pair = {existing_details.get("artifact_type"), incoming_details.get("artifact_type")}
    if pair != EVENTLOG_TYPES:
        return False
    if incoming_details.get("artifact_type") == "eventlog-event":
        # The detection arrived first: keep it as the merged row but adopt the
        # event's category/type so the timeline still shows the event.
        detection = dict(existing_details)
        existing["event_type"] = incoming["event_type"]
        existing["summary"] = incoming["summary"]
        existing["details"] = {**incoming_details, "detections": [_detection_brief(detection)]}
        return True
    detections = existing_details.setdefault("detections", [])
    if isinstance(detections, list):
        detections.append(_detection_brief(incoming_details))
    existing_details["has_detection"] = True
    return True


def _detection_brief(details: Mapping[str, object]) -> dict[str, object]:
    rule = details.get("rule")
    brief: dict[str, object] = {}
    if isinstance(rule, Mapping):
        brief["rule_id"] = rule.get("id")
        brief["rule_title"] = rule.get("title") or rule.get("name")
    for key in ("risk_score", "risk_flags", "source_record"):
        if details.get(key) not in (None, "", []):
            brief[key] = details.get(key)
    return brief
