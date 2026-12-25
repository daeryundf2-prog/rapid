"""Timezone normalization and clock-skew integrity analysis."""

from __future__ import annotations

import datetime as dt
import re
import sqlite3
from collections import Counter
from collections.abc import Mapping

from ..filetime import (
    LOCAL_TIMEZONE_LABELS,
    datetime_to_filetime,
    event_timestamp_utc_ticks,
    filetime_to_iso_7,
)
from .helpers import (
    stable_payload_sha256,
)

_OFFSET_LABEL = re.compile(r"[+-]\d{2}:?\d{2}")


def attach_timezone_sample_row_hash(sample: Mapping[str, object]) -> dict[str, object]:
    row = dict(sample)
    row["timezone_sample_row_hash"] = stable_payload_sha256(
        {
            "timestamp": row.get("timestamp"),
            "timezone": row.get("timezone"),
            "normalized_utc": row.get("normalized_utc"),
            "parser_assumption": row.get("parser_assumption"),
            "timestamp_kind": row.get("timestamp_kind"),
            "source": row.get("source"),
            "event_type": row.get("event_type"),
        }
    )
    return row


def build_timezone_validation(connection: sqlite3.Connection, case_id: str) -> dict[str, object]:
    rows = connection.execute(
        """
        SELECT timestamp, timezone, timestamp_kind, source, event_type
        FROM event
        WHERE case_id = ?
        ORDER BY timestamp ASC, id ASC
        """,
        (case_id,),
    ).fetchall()
    missing = 0
    timezone_counts: dict[str, int] = {}
    samples = []
    for row in rows:
        timestamp = str(row["timestamp"] or "")
        timezone = str(row["timezone"] or "")
        has_offset = event_timestamp_utc_ticks(timestamp)[1] == "iso-offset"
        zone_basis = timezone or ("offset-in-timestamp" if has_offset else "")
        if not zone_basis:
            missing += 1
        else:
            timezone_counts[zone_basis] = timezone_counts.get(zone_basis, 0) + 1
        zoned = with_labelled_offset(timestamp, timezone)
        normalized = parse_event_timestamp(zoned)
        wall_clock = is_wall_clock(timestamp, timezone)
        if len(samples) < 20:
            samples.append(
                attach_timezone_sample_row_hash(
                    {
                        "timestamp": timestamp,
                        "timezone": timezone,
                        "normalized_utc": _utc_instant(zoned, normalized)[1] if normalized and not wall_clock else "",
                        "timestamp_parse_status": "parsed" if normalized else "unparsed",
                        "parser_assumption": (
                            "wall-clock-zone-undetermined-not-converted"
                            if wall_clock
                            else "source-timezone-preserved"
                            if timezone
                            else "timestamp-offset-applied"
                            if has_offset
                            else "assume-utc-because-source-timezone-missing"
                        ),
                        "timestamp_kind": str(row["timestamp_kind"] or ""),
                        "source": str(row["source"] or ""),
                        "event_type": str(row["event_type"] or ""),
                    }
                )
            )
    return {
        "status": "timezone-review-required" if missing else "timezone-fields-present",
        "summary": {
            "event_count": len(rows),
            "missing_timezone_count": missing,
            "timezone_counts": timezone_counts,
        },
        "samples": samples,
        "validation_assessment": {
            "original_timestamp_preserved": True,
            "normalized_utc_assumption": "timestamps are interpreted as UTC when parser/source timezone is absent",
            "review_required": bool(missing),
        },
        "guidance": "Preserve original timestamp, source timezone, normalized UTC assumption, and parser-specific timezone notes in final reports.",
    }


CLOCK_SKEW_WARNING_EXPORT_LIMIT = 100


def attach_clock_skew_warning_row_hash(warning: Mapping[str, object]) -> dict[str, object]:
    row = dict(warning)
    row["clock_skew_warning_row_hash"] = stable_payload_sha256(
        {
            "type": row.get("type"),
            "timestamp": row.get("timestamp"),
            "source": row.get("source"),
        }
    )
    return row


def build_clock_skew_analysis(connection: sqlite3.Connection, case_id: str) -> dict[str, object]:
    rows = connection.execute(
        """
        SELECT timestamp, timezone, source, event_type, description
        FROM event
        WHERE case_id = ?
        ORDER BY timestamp ASC, id ASC
        """,
        (case_id,),
    ).fetchall()
    warnings = []
    parsed_count = 0
    instants: list[tuple[int, str]] = []
    now = dt.datetime.now(dt.timezone.utc)
    for row in rows:
        zoned = with_labelled_offset(str(row["timestamp"] or ""), str(row["timezone"] or ""))
        parsed = parse_event_timestamp(zoned)
        if parsed is None:
            continue
        parsed_count += 1
        if not is_wall_clock(str(row["timestamp"]), str(row["timezone"] or "")):
            instants.append(_utc_instant(zoned, parsed))
        if parsed.year < 1980:
            warnings.append(
                attach_clock_skew_warning_row_hash(
                    {"type": "timestamp-before-1980", "timestamp": str(row["timestamp"]), "source": str(row["source"] or "")}
                )
            )
        if parsed > now + dt.timedelta(days=2):
            warnings.append(
                attach_clock_skew_warning_row_hash(
                    {"type": "timestamp-in-future", "timestamp": str(row["timestamp"]), "source": str(row["source"] or "")}
                )
            )
    earliest = min(instants, default=(0, ""))[1]
    latest = max(instants, default=(0, ""))[1]
    warnings_for_report = warnings[:CLOCK_SKEW_WARNING_EXPORT_LIMIT]
    return {
        "status": "warnings-present" if warnings else "no-obvious-clock-skew",
        "summary": {
            "event_count": len(rows),
            "parsed_timestamp_count": parsed_count,
            "warning_count": len(warnings),
            "warning_type_counts": dict(sorted(Counter(str(warning["type"]) for warning in warnings).items())),
            "exported_warning_count": len(warnings_for_report),
            "earliest_timestamp": earliest,
            "latest_timestamp": latest,
        },
        "warnings": warnings_for_report,
        "validation_assessment": {
            "heuristic_only": True,
            "baseline_required": "Compare host/device time against acquisition notes and trusted external events.",
            "review_required": bool(warnings),
        },
        "guidance": "Clock skew detection is heuristic; compare against acquisition notes, system timezone, and trusted external timestamps.",
    }


def is_wall_clock(timestamp: str, timezone: str) -> bool:
    """A time without an offset whose zone the evidence does not establish: it has no UTC instant."""
    return timezone in LOCAL_TIMEZONE_LABELS and event_timestamp_utc_ticks(timestamp)[1] != "iso-offset"


def with_labelled_offset(timestamp: str, timezone: str) -> str:
    """``timestamp`` with the offset its ``timezone`` label states (``+09:00``), when the text has none."""
    named = _OFFSET_LABEL.fullmatch(timezone) and event_timestamp_utc_ticks(timestamp)[1] == "iso-no-offset-assumed-utc"
    return f"{timestamp.strip()}{timezone}" if named else timestamp


def _utc_instant(timestamp: str, parsed: dt.datetime) -> tuple[int, str]:
    """``(100 ns ticks, UTC text)`` of a parsed time; the text has 7 digits when the source keeps the seventh."""
    ticks = event_timestamp_utc_ticks(timestamp)[0]
    if ticks is not None and ticks % 10:
        return ticks, str(filetime_to_iso_7(ticks))
    return datetime_to_filetime(parsed) if ticks is None else ticks, parsed.isoformat()


def parse_event_timestamp(value: str) -> dt.datetime | None:
    text = value.strip()
    if not text:
        return None
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    try:
        return parsed.astimezone(dt.timezone.utc)
    except OverflowError:
        return None
