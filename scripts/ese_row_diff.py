"""ESE tables of two decoders as multisets of canonical rows, and their per-table comparison."""

from __future__ import annotations

import datetime
import json
import struct
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from rapidtriage.artifacts.windows.ese_native import EseDatabase

MAX_COMPARE_ROWS_PER_TABLE = 250_000


class Row(Protocol):
    """A decoded row: the native decoder's dict or a dissect record."""

    def get(self, name: str, /) -> Any: ...


RowHook = Callable[[str, Row], None]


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


def rapid_tables(path: Path, each_row: RowHook | None = None) -> dict[str, object]:
    """Rows of every table as RapidTriage decodes them; ``each_row`` gets the table name and each counted row."""
    db = EseDatabase(path.read_bytes())
    tables: dict[str, dict[str, object]] = {}
    for table in db.tables:
        column_names = [column.name for column in table.columns]
        datetime_columns = {column.name for column in table.columns if column.coltyp == 8}
        rows: Counter[str] = Counter()
        count = 0
        truncated = False
        for _node, row, _markers in db.iter_table_rows(table):
            if count >= MAX_COMPARE_ROWS_PER_TABLE:
                truncated = True
                break
            rows[canon_row(row, column_names, datetime_columns)] += 1
            count += 1
            if each_row is not None:
                each_row(table.name, row)
        tables[table.name] = {"rows": rows, "row_count": count, "truncated": truncated}
    return {
        "tables": tables,
        "page_size": db.page_size,
        "page_count": db.page_count,
        "limitations": list(db.limitations),
        "errors": list(db.errors),
    }


def trusted_tables(path: Path, each_row: RowHook | None = None) -> dict[str, object]:
    """Rows of every table as dissect.esedb decodes them; a table that fails keeps the rows read before the error."""
    from dissect.esedb import EseDB

    tables: dict[str, dict[str, object]] = {}
    table_errors: list[dict[str, str]] = []
    with path.open("rb") as handle:
        db = EseDB(handle)
        for table in db.tables():
            name = table.name
            column_names = list(table.column_names)
            datetime_columns = {
                column.name for column in table.columns if getattr(getattr(column, "type", None), "value", None) == 8
            }
            rows: Counter[str] = Counter()
            count = 0
            truncated = False
            try:
                for record in table.records():
                    if count >= MAX_COMPARE_ROWS_PER_TABLE:
                        truncated = True
                        break
                    row = {column: record.get(column) for column in column_names}
                    rows[canon_row(row, column_names, datetime_columns)] += 1
                    count += 1
                    if each_row is not None:
                        each_row(name, record)
            except Exception as exc:
                table_errors.append({"name": name, "error": repr(exc)[:160]})
            tables[name] = {"rows": rows, "row_count": count, "truncated": truncated}
    return {"tables": tables, "table_errors": table_errors}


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
