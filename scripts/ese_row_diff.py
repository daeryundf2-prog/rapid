"""Canonical ESE rows and their per-table comparison between two decoders."""

from __future__ import annotations

import datetime
import json
import struct
from collections import Counter


def canon_value(value: object) -> object:
    if isinstance(value, (list, tuple)):
        return [canon_value(item) for item in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        try:
            text = raw.decode("utf-16le").strip("\x00").strip()
            if text and all(ch.isprintable() or ch.isspace() for ch in text):
                return text
        except UnicodeDecodeError:
            pass
        return raw.hex()
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    if isinstance(value, str):
        return value.rstrip("\x00")
    return value


def canon_datetime(value: object) -> object:
    """Normalize JET DateTime representations.

    RapidTriage decodes coltyp 8 to an ISO string; dissect.esedb returns
    the raw little-endian int64 of the OLE Automation double.
    """
    if isinstance(value, int):
        try:
            days = struct.unpack("<d", struct.pack("<q", value))[0]
            return (datetime.datetime(1899, 12, 30) + datetime.timedelta(days=days)).isoformat()
        except (OverflowError, ValueError, struct.error):
            return value
    return value


def canon_row(row: dict[str, object], column_names: list[str], datetime_columns: set[str]) -> str:
    return json.dumps(
        {
            name: canon_datetime(row.get(name)) if name in datetime_columns else canon_value(row.get(name))
            for name in column_names
        },
        sort_keys=True,
        default=str,
    )


def compare_table_rows(
    rapid_tables: dict[str, dict[str, object]],
    trusted_tables: dict[str, dict[str, object]],
) -> tuple[list[dict[str, object]], int, int, int]:
    """Return per-table row agreement and the matched, trusted and rapid row totals."""
    table_reports: list[dict[str, object]] = []
    matched_rows = 0
    trusted_total = 0
    rapid_total = 0
    for name in sorted(set(trusted_tables) | set(rapid_tables)):
        trusted_entry = trusted_tables.get(name) or {"rows": Counter(), "row_count": 0}
        rapid_entry = rapid_tables.get(name) or {"rows": Counter(), "row_count": 0}
        trusted_rows: Counter[str] = trusted_entry["rows"]
        rapid_rows: Counter[str] = rapid_entry["rows"]
        shared = sum((trusted_rows & rapid_rows).values())
        only_trusted = sum((trusted_rows - rapid_rows).values())
        only_rapid = sum((rapid_rows - trusted_rows).values())
        matched_rows += shared
        trusted_total += sum(trusted_rows.values())
        rapid_total += sum(rapid_rows.values())
        table_reports.append(
            {
                "name": name,
                "trusted_rows": sum(trusted_rows.values()),
                "rapid_rows": sum(rapid_rows.values()),
                "matched_rows": shared,
                "only_trusted": only_trusted,
                "only_rapid": only_rapid,
                "truncated": bool(trusted_entry.get("truncated") or rapid_entry.get("truncated")),
            }
        )
    return table_reports, matched_rows, trusted_total, rapid_total
