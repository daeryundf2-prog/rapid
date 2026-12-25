"""SQLite source preview: bounded table previews and column profiles."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.source_reader.sqlite_tables import (
    is_sqlite_text_type,
    quote_sqlite_identifier,
)
from ..constants import (
    SOURCE_VIEWER_VERSION,
    SQLITE_PREVIEW_COLUMN_LIMIT,
    SQLITE_PREVIEW_ROW_LIMIT,
    SQLITE_PREVIEW_TABLE_LIMIT,
)
from ..helpers import optional_int_for_api
from .database import (
    list_sqlite_tables,
    select_sqlite_rows,
    sqlite_database_metadata,
    sqlite_preview_value,
    sqlite_primary_key_columns,
)
from .row_locator import (
    sqlite_row_entry,
    sqlite_table_query_hash,
)
from .viewer_snapshot import (
    SqliteViewerBudget,
    _sqlite_interrupted,
    open_sqlite_viewer_snapshot,
)

# WHY: a preview row count is optional evidence context; a slow COUNT on one table or VIEW must not spend the request budget.
SQLITE_VIEWER_COUNT_SECONDS = 3.0
# WHY: some SQLite versions (seen on 3.38.4) never return the first rows of an endless VIEW; that must not hide the evidence in the other tables.
SQLITE_VIEWER_ROWS_SECONDS = 3.0


def build_sqlite_preview(source_path: Path) -> dict[str, object]:
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_viewer_snapshot(source_path, provenance=provenance) as (connection, budget):
            database_metadata = sqlite_database_metadata(connection, source_path)
            database_metadata["sqlite_snapshot"] = provenance
            tables = list_sqlite_tables(connection)
            previews = [
                preview_sqlite_table(connection, table, source_path=source_path, budget=budget)
                for table in tables[:SQLITE_PREVIEW_TABLE_LIMIT]
            ]
    except sqlite3.DatabaseError as exc:
        return {
            "preview_type": "binary",
            "message": f"SQLite preview failed: {exc}",
            "sqlite": {"tables": [], "table_count": 0, "error": str(exc)},
        }
    return {
        "preview_type": "sqlite",
        "message": "SQLite table preview is available.",
        "viewer_metadata": {
            "source_format": "sqlite",
            "strategy": "read-only-table-preview",
            "preview_status": "available",
            "parser": "rapidtriage.source-viewer.sqlite",
            "parser_version": SOURCE_VIEWER_VERSION,
            "table_limit": SQLITE_PREVIEW_TABLE_LIMIT,
            "row_limit": SQLITE_PREVIEW_ROW_LIMIT,
        },
        "sqlite": {
            "table_count": len(tables),
            "database_metadata": database_metadata,
            "sidecar_state_profile": database_metadata.get("sidecar_state_profile", {}),
            "tables": previews,
            "table_profiles": build_sqlite_table_profiles(previews),
            "table_limit": SQLITE_PREVIEW_TABLE_LIMIT,
            "row_limit": SQLITE_PREVIEW_ROW_LIMIT,
            "column_limit": SQLITE_PREVIEW_COLUMN_LIMIT,
            "truncated": len(tables) > SQLITE_PREVIEW_TABLE_LIMIT,
        },
    }


def preview_sqlite_table(
    connection: sqlite3.Connection, table: str, *, source_path: Path | None = None, budget: SqliteViewerBudget
) -> dict[str, object]:
    """Columns, row count and first rows of one table; ``rows_status`` says when they could not be read."""
    preview: dict[str, object] = {
        "name": table,
        "columns": [],
        "column_details": [],
        "column_count": 0,
        "row_count": None,
        "row_count_status": "error",
        "rows": [],
        "rows_status": "read",
        "schema_sql": "",
        "object_type": "table",
        "indexes": [],
        "primary_key_columns": [],
        "truncated_columns": False,
        "truncated_rows": False,
        "truncated_indexes": False,
    }
    try:
        _read_sqlite_table(connection, table, preview, source_path=source_path, budget=budget)
    except sqlite3.DatabaseError as exc:
        preview["rows_status"] = "time-budget-exceeded" if _sqlite_interrupted(exc) else "error"
        preview["row_count_status"] = preview["rows_status"]
        preview["rows_error"] = str(exc)
    return preview


def _read_sqlite_table(
    connection: sqlite3.Connection,
    table: str,
    preview: dict[str, object],
    *,
    source_path: Path | None,
    budget: SqliteViewerBudget,
) -> None:
    quoted = quote_sqlite_identifier(table)
    schema_row = connection.execute(
        "SELECT type, sql FROM sqlite_master WHERE name = ? ORDER BY type LIMIT 1",
        (table,),
    ).fetchone()
    if schema_row is not None:
        preview.update(schema_sql=str(schema_row["sql"] or ""), object_type=str(schema_row["type"] or "table"))
    column_rows = connection.execute(f"PRAGMA table_info({quoted})").fetchall()
    column_details = [
        {
            "cid": optional_int_for_api(row["cid"]),
            "name": str(row["name"]),
            "type": str(row["type"] or ""),
            "notnull": bool(row["notnull"]),
            "default_value": sqlite_preview_value(row["dflt_value"]),
            "primary_key_position": optional_int_for_api(row["pk"]) or 0,
        }
        for row in column_rows
    ]
    columns = [str(column["name"]) for column in column_details]
    index_rows = connection.execute(f"PRAGMA index_list({quoted})").fetchall()
    indexes = [
        {
            "name": str(row["name"]),
            "unique": bool(row["unique"]),
            "origin": str(row["origin"] or ""),
            "partial": bool(row["partial"]) if "partial" in row.keys() else False,
        }
        for row in index_rows[:8]
    ]
    selected_columns = columns[:SQLITE_PREVIEW_COLUMN_LIMIT]
    primary_key_columns = sqlite_primary_key_columns(column_rows)
    preview.update(
        columns=selected_columns,
        column_details=column_details[:SQLITE_PREVIEW_COLUMN_LIMIT],
        column_count=len(columns),
        indexes=indexes,
        primary_key_columns=primary_key_columns,
        truncated_columns=len(columns) > SQLITE_PREVIEW_COLUMN_LIMIT,
        truncated_indexes=len(index_rows) > 8,
    )
    if selected_columns:
        query_hash = sqlite_table_query_hash(
            table=table,
            columns=selected_columns,
            offset=0,
            limit=SQLITE_PREVIEW_ROW_LIMIT,
            where_column=None,
            where_contains=None,
            order_by=None,
            descending=False,
        )
        with budget.statement_limit(SQLITE_VIEWER_ROWS_SECONDS):
            row_cursor, rowid_available = select_sqlite_rows(
                connection, selected_columns, f"{quoted} LIMIT ?", (SQLITE_PREVIEW_ROW_LIMIT,)
            )
            preview["rows"] = [
                sqlite_row_entry(
                    row,
                    source_path=source_path,
                    table=table,
                    columns=selected_columns,
                    primary_key_columns=primary_key_columns,
                    row_number=index,
                    rowid_available=rowid_available,
                    offset=0,
                    limit=SQLITE_PREVIEW_ROW_LIMIT,
                    query_hash=query_hash,
                    source_context="preview",
                )
                for index, row in enumerate(row_cursor, start=1)
            ]
    try:
        with budget.statement_limit(SQLITE_VIEWER_COUNT_SECONDS):
            count = connection.execute(f"SELECT COUNT(*) AS count FROM {quoted}").fetchone()["count"]
    except sqlite3.DatabaseError as exc:
        preview["row_count_status"] = "time-budget-exceeded" if _sqlite_interrupted(exc) else "error"
    else:
        preview.update(row_count=count, row_count_status="counted", truncated_rows=count > SQLITE_PREVIEW_ROW_LIMIT)


def build_sqlite_table_profiles(previews: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    profiles: list[dict[str, object]] = []
    for table in previews:
        column_details = table.get("column_details") if isinstance(table.get("column_details"), list) else []
        text_columns = [
            str(column.get("name"))
            for column in column_details
            if isinstance(column, Mapping) and is_sqlite_text_type(str(column.get("type") or ""))
        ]
        blob_columns = [
            str(column.get("name"))
            for column in column_details
            if isinstance(column, Mapping) and "BLOB" in str(column.get("type") or "").upper()
        ]
        timestamp_candidates = [
            str(column.get("name"))
            for column in column_details
            if isinstance(column, Mapping) and any(token in str(column.get("name") or "").lower() for token in ("time", "date", "created", "modified"))
        ]
        profiles.append(
            {
                "name": str(table.get("name") or ""),
                "object_type": str(table.get("object_type") or "table"),
                "row_count": table.get("row_count"),
                "column_count": table.get("column_count"),
                "primary_key_columns": list(table.get("primary_key_columns") or []),
                "text_columns": text_columns[:20],
                "blob_columns": blob_columns[:20],
                "timestamp_column_candidates": timestamp_candidates[:20],
                "searchable_text_column_count": len(text_columns),
                "has_indexes": bool(table.get("indexes")),
                "truncated_rows": bool(table.get("truncated_rows")),
            }
        )
    return profiles
