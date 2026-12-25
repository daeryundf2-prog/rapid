"""Deleted rows of one database for the source viewer."""

from __future__ import annotations

from pathlib import Path

from ....artifacts.secret_values import shown_row_values
from ....core.sqlite_wal import read_deleted_rows
from ....core.sqlite_wal.deleted_rows import (
    DELETED_ROWS_PARSER_VERSION,
    DeletedRow,
    shown_value,
)

DELETED_ROWS_VIEWER_LIMIT = 2_000


def build_sqlite_deleted_rows(source_path: Path) -> dict[str, object]:
    found = read_deleted_rows(source_path, max_rows=DELETED_ROWS_VIEWER_LIMIT)
    return {
        "profile_version": DELETED_ROWS_PARSER_VERSION,
        "status": found.status,
        "rows": [{**row.facts(), "values": _values(row)} for row in found.rows],
        "still_present_count": found.still_present,
        "unclear_count": found.unclear,
        "limits_ko": found.limits_ko,
    }


def _values(row: DeletedRow) -> dict[str, object]:
    shown = shown_row_values(row.values, named=bool(row.table), tables=row.fitting_tables, columns=row.fitting_columns)
    return {name: shown_value(value) for name, value in shown.items()}  # type: ignore[arg-type]
