"""One page of a SQLite table."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

from fastapi import HTTPException

from ....core.source_reader.sqlite_tables import (
    escape_sqlite_like,
    quote_sqlite_identifier,
)
from ..constants import (
    SQLITE_PREVIEW_COLUMN_LIMIT,
    SQLITE_TABLE_PAGE_MAX_ROWS,
)
from .database import (
    list_sqlite_tables,
    select_sqlite_rows,
    sqlite_primary_key_columns,
)
from .row_locator import sqlite_row_entry, sqlite_table_query_hash
from .viewer_snapshot import open_sqlite_viewer_snapshot


def _table_page_filter(
    all_columns: Sequence[str],
    *,
    where_column: str | None,
    where_contains: str | None,
    order_by: str | None,
    descending: bool,
) -> tuple[str, str, list[object]]:
    """``(where_sql, order_sql, params)`` of a page request; 400 for a column the table does not have."""
    where_sql = ""
    params: list[object] = []
    if where_column or where_contains:
        if not where_column or where_contains is None:
            raise HTTPException(status_code=400, detail="where_column and where_contains must be provided together")
        if where_column not in all_columns:
            raise HTTPException(status_code=400, detail="where_column is not a column in the selected table")
        where_sql = f" WHERE CAST({quote_sqlite_identifier(where_column)} AS TEXT) LIKE ? ESCAPE '\\'"
        params.append("%" + escape_sqlite_like(where_contains) + "%")
    order_sql = ""
    if order_by:
        if order_by not in all_columns:
            raise HTTPException(status_code=400, detail="order_by is not a column in the selected table")
        order_sql = f" ORDER BY {quote_sqlite_identifier(order_by)} {'DESC' if descending else 'ASC'}"
    return where_sql, order_sql, params


class _TablePage(NamedTuple):
    columns: list[str]
    column_count: int
    primary_key_columns: list[str]
    query_hash: str
    rows: list[dict[str, object]]
    total: int


def _read_table_page(
    connection: sqlite3.Connection,
    source_path: Path,
    table: str,
    *,
    offset: int,
    limit: int,
    where_column: str | None,
    where_contains: str | None,
    order_by: str | None,
    descending: bool,
) -> _TablePage:
    """The requested rows and the filtered total; 404/400 for an unknown table or column."""
    tables = set(list_sqlite_tables(connection))
    if table not in tables:
        raise HTTPException(status_code=404, detail="table not found in SQLite database")
    quoted_table = quote_sqlite_identifier(table)
    column_rows = connection.execute(f"PRAGMA table_info({quoted_table})").fetchall()
    all_columns = [str(row["name"]) for row in column_rows]
    if not all_columns:
        raise HTTPException(status_code=400, detail="table has no readable columns")
    selected_columns = all_columns[:SQLITE_PREVIEW_COLUMN_LIMIT]
    where_sql, order_sql, params = _table_page_filter(
        all_columns,
        where_column=where_column,
        where_contains=where_contains,
        order_by=order_by,
        descending=descending,
    )
    count_row = connection.execute(f"SELECT COUNT(*) AS count FROM {quoted_table}{where_sql}", params).fetchone()
    total = int(count_row["count"] or 0)
    primary_key_columns = sqlite_primary_key_columns(column_rows)
    query_hash = sqlite_table_query_hash(
        table=table,
        columns=selected_columns,
        offset=offset,
        limit=limit,
        where_column=where_column,
        where_contains=where_contains,
        order_by=order_by,
        descending=descending,
    )
    row_cursor, rowid_available = select_sqlite_rows(
        connection,
        selected_columns,
        f"{quoted_table}{where_sql}{order_sql} LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    rows = [
        sqlite_row_entry(
            row,
            source_path=source_path,
            table=table,
            columns=selected_columns,
            primary_key_columns=primary_key_columns,
            row_number=offset + index,
            rowid_available=rowid_available,
            offset=offset,
            limit=limit,
            query_hash=query_hash,
            source_context="page",
        )
        for index, row in enumerate(row_cursor, start=1)
    ]
    return _TablePage(selected_columns, len(all_columns), primary_key_columns, query_hash, rows, total)


def build_sqlite_table_page(
    *,
    run_id: str,
    source_path: Path,
    table: str,
    offset: int,
    limit: int,
    where_column: str | None,
    where_contains: str | None,
    order_by: str | None,
    descending: bool,
) -> dict[str, object]:
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_viewer_snapshot(source_path, provenance=provenance) as (connection, _):
            page = _read_table_page(
                connection,
                source_path,
                table,
                offset=offset,
                limit=limit,
                where_column=where_column,
                where_contains=where_contains,
                order_by=order_by,
                descending=descending,
            )
    except sqlite3.DatabaseError as exc:
        raise HTTPException(status_code=400, detail=f"SQLite table page failed: {exc}") from exc
    rows, total = page.rows, page.total
    next_offset = offset + len(rows)
    has_next = next_offset < total
    return {
        "command": "source-sqlite-table",
        "sqlite_snapshot": provenance,
        "profile_version": "sqlite-table-page-v1",
        "path": str(source_path),
        "name": source_path.name,
        "table": table,
        "columns": page.columns,
        "column_count": page.column_count,
        "primary_key_columns": page.primary_key_columns,
        "rows": rows,
        "pagination": {
            "offset": offset,
            "limit": limit,
            "returned": len(rows),
            "total": total,
            "has_next": has_next,
            "next_offset": next_offset if has_next else None,
            "max_page_rows": SQLITE_TABLE_PAGE_MAX_ROWS,
        },
        "where": {
            "column": where_column or "",
            "contains": where_contains or "",
            "mode": "contains" if where_column and where_contains is not None else "none",
            "arbitrary_sql_allowed": False,
        },
        "order_by": {
            "column": order_by or "",
            "direction": "desc" if order_by and descending else ("asc" if order_by else ""),
        },
        "read_only": True,
        "copy_safe_citation": {
            "text": (
                f"Source={source_path.name}; sqlite_table={table}; offset={offset}; limit={limit}; "
                f"returned={len(rows)}; where={where_column or ''}:{where_contains or ''}; query_hash={page.query_hash}"
            ),
            "redacts_full_path": True,
        },
    }
