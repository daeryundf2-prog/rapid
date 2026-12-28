"""Bounded, redacted SQLite schema and timeline inventory."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import sqlite3
from collections.abc import Mapping
from fractions import Fraction
from pathlib import Path

from ....core.sqlite_snapshot import sqlite_snapshot_reference
from ....core.unread_evidence import note_zeroed_start
from ..._markup import strip_certain_tags
from ..._shared import mapping_field, read_prefix
from ..common import open_sqlite_snapshot

UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
UNIX_2101_MICROSECONDS = 4_133_980_800_000_000
# WHY: format: (parse status, value it must exceed, seconds from its epoch to 1970, units per second), largest numbers first.
SQLITE_NUMERIC_TIMES = (
    ("windows-filetime-100ns", 11_644_473_600_000_000, 11_644_473_600, 10_000_000),
    ("webkit-microseconds", 11_644_473_600_000, 11_644_473_600, 1_000_000),
    ("unix-microseconds", 100_000_000_000_000, 0, 1_000_000),
    ("unix-milliseconds", 100_000_000_000, 0, 1_000),
    ("unix-seconds", 0, 0, 1),
)
# WHY: evidence row limit of one database; the inventory says when it (or the per-table sample limit) cuts.
TIMELINE_ROW_LIMIT = 5_000
# WHY: evidence: tables whose rows are the activities or notifications themselves; the others describe or refer to them.
TIMELINE_EVENT_TABLES = frozenset({"activity", "activityoperation", "notification"})


def sqlite_schema_inventory(
    path: Path, *, max_tables: int = 40, max_columns: int = 80
) -> dict[str, object]:
    """Tables, columns and first rows; of the ``TIMELINE_EVENT_TABLES`` up to ``TIMELINE_ROW_LIMIT`` rows."""
    inventory: dict[str, object] = {
        "profile_version": "windows-system-sqlite-schema-inventory-v1",
        "opened_readonly": False,
        "table_count": 0,
        "total_row_count": 0,
        "tables": [],
        "values_redacted": True,
    }
    if read_prefix(path, 16) != b"SQLite format 3\x00":
        inventory["open_status"] = "not-sqlite-header"
        # WHY: format: newer versions of Windows encrypt the Recall database.
        note_zeroed_start(path)
        return inventory
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(path, provenance=provenance) as connection:
            table_names = [
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name"
                ).fetchall()
            ]
            tables = []
            total_rows = 0
            for table_name in table_names[:max_tables]:
                columns = sqlite_table_columns(connection, table_name)[:max_columns]
                row_count = sqlite_row_count(connection, table_name)
                if isinstance(row_count, int):
                    total_rows += row_count
                limit = TIMELINE_ROW_LIMIT if table_name.lower() in TIMELINE_EVENT_TABLES else 10
                samples = sqlite_normalized_timeline_samples(connection, table_name, columns, limit=limit)
                tables.append(
                    {
                        "name": table_name,
                        "columns": columns,
                        "row_count": row_count,
                        "semantic_profile": sqlite_table_semantic_profile(table_name, columns),
                        "redacted_row_samples": sqlite_redacted_row_samples(connection, table_name, columns),
                        "normalized_timeline_samples": samples,
                        # WHY: evidence completeness: only the first rows of a table become timeline rows.
                        "timeline_samples_truncated": bool(samples) and isinstance(row_count, int) and row_count > len(samples),
                    }
                )
            inventory.update(
                {
                    "opened_readonly": True,
                    "open_status": "opened",
                    "table_count": len(table_names),
                    "tables_truncated": len(table_names) > len(tables),
                    "total_row_count": total_rows,
                    "tables": tables,
                    "semantic_summary": sqlite_semantic_summary(tables),
                    # Rows present only in the WAL are not covered by the database
                    # hash; the inventory names the file set it was read from.
                    "source_snapshot": sqlite_snapshot_reference(provenance),
                }
            )
    except (sqlite3.Error, OSError) as exc:
        inventory["open_status"] = "sqlite-open-failed"
        inventory["sqlite_error"] = str(exc)[:240]
    return inventory


def sqlite_table_columns(connection: sqlite3.Connection, table_name: str) -> list[str]:
    if not safe_sqlite_identifier(table_name):
        return []
    try:
        return [str(row[1]) for row in connection.execute(f'PRAGMA table_info("{table_name}")').fetchall()]
    except sqlite3.Error:
        return []


def sqlite_row_count(connection: sqlite3.Connection, table_name: str) -> int | None:
    if not safe_sqlite_identifier(table_name):
        return None
    try:
        row = connection.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()
        return int(row[0]) if row else None
    except sqlite3.Error:
        return None


def safe_sqlite_identifier(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", value))


# WHY: evidence time preference for timeline samples: arrival/start, creation, last change, then generic
# time/date and update columns; expiry/expiration columns are future deadlines (a
# notification's ExpiryTime is typically days after it arrived) and are never the event time.
SQLITE_TIME_COLUMN_PRIORITY = (
    ("arrival", "start"),
    ("created", "creation"),
    ("lastmodified", "lastupdated"),
    ("time", "date"),
    ("updated", "modified"),
)
SQLITE_DEADLINE_TIME_TOKENS = ("expiry", "expiration", "expires", "deadline")


def sqlite_time_column_rank(column: str) -> int:
    lowered = column.lower()
    if any(token in lowered for token in SQLITE_DEADLINE_TIME_TOKENS):
        return len(SQLITE_TIME_COLUMN_PRIORITY) + 1
    for rank, tokens in enumerate(SQLITE_TIME_COLUMN_PRIORITY):
        if any(token in lowered for token in tokens):
            return rank
    return len(SQLITE_TIME_COLUMN_PRIORITY)


def sqlite_table_semantic_profile(table_name: str, columns: list[str]) -> dict[str, object]:
    lowered_name = table_name.lower()
    lowered_columns = {column.lower(): column for column in columns}
    app_columns = [original for lowered, original in lowered_columns.items() if any(token in lowered for token in ("app", "package", "aumid"))]
    text_columns = [
        original
        for lowered, original in lowered_columns.items()
        if any(token in lowered for token in ("title", "text", "payload", "message", "body", "display", "description"))
    ]
    time_columns = sorted(
        (
            original
            for lowered, original in lowered_columns.items()
            if any(token in lowered for token in ("time", "date", "created", "updated", "modified", "expiry", "expiration"))
        ),
        key=sqlite_time_column_rank,
    )
    id_columns = [original for lowered, original in lowered_columns.items() if lowered in {"id", "activityid", "notificationid"} or lowered.endswith("id")]
    if "activity" in lowered_name:
        family = "activity"
    elif "notification" in lowered_name or "toast" in lowered_name or "wpn" in lowered_name:
        family = "notification"
    else:
        family = "generic-system-sqlite"
    return {
        "family": family,
        "app_columns": app_columns[:12],
        "text_columns": text_columns[:12],
        "time_columns": time_columns[:12],
        "id_columns": id_columns[:12],
        "semantic_confidence": "medium" if app_columns or text_columns or time_columns else "low",
    }


def sqlite_semantic_summary(tables: list[dict[str, object]]) -> dict[str, object]:
    families: dict[str, int] = {}
    app_column_count = 0
    text_column_count = 0
    time_column_count = 0
    timeline_candidate_count = 0
    timeline_source_rows = 0
    for table in tables:
        profile = mapping_field(table, "semantic_profile")
        family = str(profile.get("family") or "unknown")
        families[family] = families.get(family, 0) + 1
        app_column_count += len(profile.get("app_columns", [])) if isinstance(profile.get("app_columns"), list) else 0
        text_column_count += len(profile.get("text_columns", [])) if isinstance(profile.get("text_columns"), list) else 0
        time_column_count += len(profile.get("time_columns", [])) if isinstance(profile.get("time_columns"), list) else 0
        samples = table.get("normalized_timeline_samples")
        timeline_candidate_count += len(samples) if isinstance(samples, list) else 0
        timeline_source_rows += int(table.get("row_count") or 0) if samples else 0
    return {
        "families": families,
        "app_column_count": app_column_count,
        "text_column_count": text_column_count,
        "time_column_count": time_column_count,
        "timeline_candidate_count": timeline_candidate_count,
        "timeline_source_row_count": timeline_source_rows,
        "timeline_rows_truncated": timeline_source_rows > min(timeline_candidate_count, TIMELINE_ROW_LIMIT),
        "semantic_decode_status": "schema-guided-redacted-samples",
    }


def sqlite_redacted_row_samples(
    connection: sqlite3.Connection,
    table_name: str,
    columns: list[str],
    *,
    limit: int = 3,
) -> list[dict[str, object]]:
    if not safe_sqlite_identifier(table_name) or not columns:
        return []
    try:
        rows = connection.execute(f'SELECT * FROM "{table_name}" LIMIT {int(limit)}').fetchall()
    except sqlite3.Error:
        return []
    samples: list[dict[str, object]] = []
    for row in rows:
        sample: dict[str, object] = {}
        for column in columns[:20]:
            value = row[column] if column in row.keys() else None
            sample[column] = redacted_sqlite_value(value)
        samples.append(sample)
    return samples


def sqlite_normalized_timeline_samples(
    connection: sqlite3.Connection,
    table_name: str,
    columns: list[str],
    *,
    limit: int = 10,
) -> list[dict[str, object]]:
    if not safe_sqlite_identifier(table_name) or not columns:
        return []
    profile = sqlite_table_semantic_profile(table_name, columns)
    app_column = first_semantic_column(profile, "app_columns")
    text_column = first_semantic_column(profile, "text_columns")
    time_column = first_semantic_column(profile, "time_columns")
    if time_column and sqlite_time_column_rank(time_column) > len(SQLITE_TIME_COLUMN_PRIORITY):
        time_column = None  # only a deadline column (ExpiryTime): no event time
    deadline_columns = [
        str(column)
        for column in profile.get("time_columns") or []
        if sqlite_time_column_rank(str(column)) > len(SQLITE_TIME_COLUMN_PRIORITY)
    ]
    id_column = first_semantic_column(profile, "id_columns")
    if not any((app_column, text_column, time_column, id_column)):
        return []
    try:
        rows = connection.execute(f'SELECT rowid AS "__rapid_rowid__", * FROM "{table_name}" LIMIT {int(limit)}').fetchall()
    except sqlite3.Error:
        try:
            rows = connection.execute(f'SELECT * FROM "{table_name}" LIMIT {int(limit)}').fetchall()
        except sqlite3.Error:
            return []
    samples: list[dict[str, object]] = []
    for row in rows:
        row_keys = set(row.keys())
        row_id = row["__rapid_rowid__"] if "__rapid_rowid__" in row_keys else None
        app_value = row[app_column] if app_column and app_column in row_keys else None
        text_value = row[text_column] if text_column and text_column in row_keys else None
        time_value = row[time_column] if time_column and time_column in row_keys else None
        id_value = row[id_column] if id_column and id_column in row_keys else None
        normalized_time = normalize_sqlite_time_value(time_value)
        decoded_text_hint = decode_activity_notification_text_hint(text_value)
        source_values = {
            column: row[column]
            for column in columns[:20]
            if column in row_keys
        }
        row_digest = hashlib.sha256(
            repr(sorted((key, str(value)) for key, value in source_values.items())).encode("utf-8", errors="replace")
        ).hexdigest()
        samples.append(
            {
                "timeline_type": str(profile.get("family") or "generic-system-sqlite"),
                "table": table_name,
                "rowid": row_id,
                "id_column": id_column,
                "id_preview": redact_scalar_preview(id_value),
                "app_column": app_column,
                "app_preview": redact_scalar_preview(app_value),
                "text_column": text_column,
                "text_preview": redact_scalar_preview(text_value),
                "decoded_text_hint": decoded_text_hint,
                "time_column": time_column,
                "time_preview": redact_scalar_preview(time_value),
                "normalized_time": normalized_time.get("iso8601"),
                "time_parse_status": normalized_time.get("parse_status"),
                "secondary_times": {
                    column: {
                        "label": "expiry",
                        "normalized_time": normalize_sqlite_time_value(row[column]).get("iso8601"),
                        "note_ko": "만료 예정 시각(이벤트 발생 시각 아님)",
                    }
                    for column in deadline_columns
                    if column in row_keys and row[column] not in (None, "", 0)
                },
                "row_hash": row_digest,
                "source_locator": {
                    "viewer": "sqlite",
                    "table": table_name,
                    "rowid": row_id,
                    "id_column": id_column,
                    "time_column": time_column,
                },
                "reportability": "triage-timeline-candidate",
                "validation_required": True,
            }
        )
    return samples


def decode_activity_notification_text_hint(value: object) -> dict[str, object]:
    if value in (None, b""):
        return {"status": "empty", "format": "none", "preview": "", "text_sha256": ""}
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
        value_format = "bytes-text"
    else:
        text = str(value)
        value_format = "plain-text"
    stripped = text.strip()
    if not stripped:
        return {"status": "empty", "format": value_format, "preview": "", "text_sha256": ""}
    stripped, marked_up = strip_certain_tags(stripped)
    if marked_up:
        value_format = "xml-or-html-text"
    stripped = re.sub(r"\s+", " ", stripped).strip()
    return {
        "status": "decoded" if stripped else "empty-after-tag-strip",
        "format": value_format,
        "preview": stripped[:300],
        "text_sha256": hashlib.sha256(stripped.encode("utf-8", errors="replace")).hexdigest() if stripped else "",
        "validation_status": "triage-text-hint-unvalidated",
    }


def first_semantic_column(profile: Mapping[str, object], key: str) -> str | None:
    values = profile.get(key)
    if isinstance(values, list) and values:
        return str(values[0])
    return None


def redact_scalar_preview(value: object) -> dict[str, object]:
    redacted = redacted_sqlite_value(value)
    return {
        "type": redacted["type"],
        "preview": redacted["preview"],
        "sha256": redacted["sha256"],
    }


def normalize_sqlite_time_value(value: object) -> dict[str, object]:
    if value in (None, ""):
        return {"iso8601": None, "parse_status": "empty"}
    if isinstance(value, bytes):
        return {"iso8601": None, "parse_status": "bytes-not-decoded"}
    text = str(value).strip()
    if not text:
        return {"iso8601": None, "parse_status": "empty"}
    parsed = parse_numeric_timestamp(text)
    if parsed:
        return parsed
    try:
        moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return {"iso8601": None, "parse_status": "unrecognized"}
    if moment.tzinfo is None:
        # No offset in the source: the source timezone is unknown, so the value
        # is kept as written (never shifted by the analysis host's timezone).
        return {"iso8601": moment.isoformat(), "parse_status": "iso8601-naive", "timezone": "unknown"}
    try:
        return {"iso8601": moment.astimezone(dt.timezone.utc).isoformat(), "parse_status": "iso8601", "timezone": "utc"}
    except OverflowError:
        return {"iso8601": None, "parse_status": "iso8601-out-of-range"}


def parse_numeric_timestamp(text: str) -> dict[str, object] | None:
    if not re.fullmatch(r"-?\d+(?:\.\d+)?", text):
        return None
    # WHY: a FILETIME has 18 digits and float keeps 15, so float arithmetic moves the timestamp by microseconds.
    value = Fraction(text)
    for parse_status, lowest, epoch_seconds, units_per_second in SQLITE_NUMERIC_TIMES:
        micros = (value / units_per_second - epoch_seconds) * 1_000_000 // 1
        if value > lowest and 0 <= micros < UNIX_2101_MICROSECONDS:
            moment = UNIX_EPOCH + dt.timedelta(microseconds=micros)
            return {"iso8601": moment.isoformat(), "parse_status": parse_status}
    return {"iso8601": None, "parse_status": "numeric-out-of-range"}


def redacted_sqlite_value(value: object) -> dict[str, object]:
    if value is None:
        return {"type": "null", "preview": "", "sha256": ""}
    if isinstance(value, bytes):
        preview = value[:16].hex()
        digest_source = value
        value_type = "bytes"
    else:
        text = str(value)
        preview = text[:80]
        digest_source = text.encode("utf-8", errors="replace")
        value_type = type(value).__name__
    return {
        "type": value_type,
        "preview": preview,
        "sha256": hashlib.sha256(digest_source).hexdigest(),
    }
