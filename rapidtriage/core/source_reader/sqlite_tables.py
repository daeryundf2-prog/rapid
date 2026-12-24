"""Read-only SQLite table previews."""

from __future__ import annotations

import hashlib
import math
import sqlite3
from collections.abc import Sequence
from pathlib import Path

from ..sqlite_snapshot import open_sqlite_snapshot
from ..zip_members import SourceReadError
from .constants import DEFAULT_SQLITE_ROW_LIMIT, MAX_SQLITE_ROW_LIMIT
from .values import normalize_limit, stable_json_hash


def build_sqlite_table_preview(
    source_path: Path,
    *,
    table: str,
    offset: int,
    limit: int,
    where_column: str | None = None,
    where_contains: str | None = None,
) -> dict[str, object]:
    limit = normalize_limit(limit, default=DEFAULT_SQLITE_ROW_LIMIT, maximum=MAX_SQLITE_ROW_LIMIT)
    offset = max(0, int(offset or 0))
    try:
        provenance: dict[str, object] = {}
        with open_sqlite_snapshot(source_path, provenance=provenance) as connection:
            tables = list_sqlite_tables(connection)
            if table not in tables:
                raise SourceReadError(f"sqlite table not found: {table}")
            columns = sqlite_table_columns(connection, table)
            if not columns:
                raise SourceReadError(f"sqlite table has no readable columns: {table}")
            if where_column and where_column not in columns:
                raise SourceReadError(f"sqlite filter column not found in {table}: {where_column}")
            payload = sqlite_table_payload(
                connection,
                source_path=source_path,
                table=table,
                columns=columns,
                offset=offset,
                limit=limit,
                where_column=where_column,
                where_contains=where_contains,
            )
            payload["sqlite_snapshot"] = provenance
            return payload
    except sqlite3.DatabaseError as exc:
        raise SourceReadError(f"sqlite read failed for {source_path}: {exc}") from exc


def sqlite_table_payload(
    connection: sqlite3.Connection,
    *,
    source_path: Path,
    table: str,
    columns: Sequence[str],
    offset: int,
    limit: int,
    where_column: str | None,
    where_contains: str | None,
) -> dict[str, object]:
    quoted_table = quote_sqlite_identifier(table)
    selected_columns = list(columns[:32])
    select_clause = ", ".join(quote_sqlite_identifier(column) for column in selected_columns)
    where_sql = ""
    params: list[object] = []
    if where_column and where_contains is not None:
        where_sql = f" WHERE CAST({quote_sqlite_identifier(where_column)} AS TEXT) LIKE ? ESCAPE '\\'"
        params.append(f"%{escape_sqlite_like(where_contains)}%")

    total_rows = int(connection.execute(f"SELECT COUNT(*) FROM {quoted_table}{where_sql}", params).fetchone()[0])
    rowid_name = sqlite_table_rowid_name(connection, table)
    has_rowid = bool(rowid_name)
    rowid_select = f"{rowid_name} AS __rapid_rowid__, " if has_rowid else ""
    order_sql = f" ORDER BY {rowid_name}" if has_rowid else ""
    row_params = [*params, limit, offset]
    rows = connection.execute(
        f"SELECT {rowid_select}{select_clause} FROM {quoted_table}{where_sql}{order_sql} LIMIT ? OFFSET ?",
        row_params,
    ).fetchall()
    normalized_rows = [sqlite_row_payload(row, selected_columns, include_rowid=has_rowid) for row in rows]
    manifest = {
        "manifest_version": "source-read-sqlite-table-locator-v1",
        "source_path": str(source_path),
        "source_size": source_path.stat().st_size,
        "table": table,
        "columns": selected_columns,
        "rowid_supported": has_rowid,
        "offset": offset,
        "limit": limit,
        "returned_row_count": len(normalized_rows),
        "total_matching_rows": total_rows,
        "where_column": where_column or "",
        "where_contains_sha256": hashlib.sha256(where_contains.encode("utf-8", "surrogatepass")).hexdigest()
        if where_contains is not None
        else "",
        "row_hashes": [row["row_hash"] for row in normalized_rows],
        "truncated": offset + len(normalized_rows) < total_rows,
        "commercial_gap_ids": ["#54"],
        "report_use_warning": "Use source hash, table locator, and trusted SQLite/schema validation before report-grade use.",
    }
    manifest_hash = stable_json_hash(manifest)
    manifest["manifest_hash"] = manifest_hash
    return {
        "preview_type": "sqlite-table",
        "strategy": "bounded-sqlite-table-page",
        "message": "SQLite table page preview is available.",
        "table": table,
        "columns": selected_columns,
        "rowid_supported": has_rowid,
        "offset": offset,
        "limit": limit,
        "row_count": len(normalized_rows),
        "total_matching_rows": total_rows,
        "truncated": bool(manifest["truncated"]),
        "where_column": where_column or "",
        "where_contains_present": where_contains is not None,
        "rows": normalized_rows,
        "sqlite_table_locator_manifest": manifest,
        "sqlite_table_locator_manifest_hash": manifest_hash,
        "core_accuracy_gates": {
            "component": "source-read-sqlite-table-locator",
            "satisfied_checks": [
                "read-only sqlite connection",
                "identifier allowlist from sqlite_master and pragma_table_info",
                "bounded row limit enforced",
                "row-level locator hash emitted",
            ],
            "remaining_blockers": [
                "deleted-row and WAL replay are not implemented in source-read",
                "trusted sqlite query/schema diff is required before court use",
            ],
        },
    }


def list_sqlite_tables(connection: sqlite3.Connection) -> list[str]:
    rows = connection.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
          AND name NOT LIKE 'sqlite!_%' ESCAPE '!'
        ORDER BY name
        """
    ).fetchall()
    return [str(row[0]) for row in rows]


def sqlite_table_columns(connection: sqlite3.Connection, table: str) -> list[str]:
    rows = connection.execute(f"PRAGMA table_info({quote_sqlite_identifier(table)})").fetchall()
    return [str(row["name"] if isinstance(row, sqlite3.Row) else row[1]) for row in rows]


def sqlite_rowid_name(connection: sqlite3.Connection, source_sql: str, params: Sequence[object] = ()) -> str:
    """The name that reads SQLite's own row number FROM ``source_sql``; empty when columns took all three names.

    A column named ``rowid``, ``_rowid_`` or ``oid`` hides that name (https://www.sqlite.org/lang_createtable.html#rowid).
    """
    columns = connection.execute(f"SELECT * FROM (SELECT * FROM {source_sql}) LIMIT 0", params).description
    taken = {str(column[0]).lower() for column in columns}
    return next((name for name in ("rowid", "_rowid_", "oid") if name not in taken), "")


def sqlite_table_rowid_name(connection: sqlite3.Connection, table: str) -> str:
    """:func:`sqlite_rowid_name` of ``table``; empty also for a table that has no row numbers."""
    source = quote_sqlite_identifier(table)
    try:
        name = sqlite_rowid_name(connection, source)
        if name:
            connection.execute(f"SELECT {name} FROM {source} LIMIT 1").fetchone()
        return name
    except sqlite3.DatabaseError:
        return ""


def sqlite_row_payload(row: sqlite3.Row, columns: Sequence[str], *, include_rowid: bool) -> dict[str, object]:
    values = {column: sqlite_preview_value(row[column]) for column in columns}
    locator = {
        "locator_type": "sqlite-table-row",
        "rowid": row["__rapid_rowid__"] if include_rowid else None,
        "columns": list(columns),
    }
    row_core = {
        "rowid": row["__rapid_rowid__"] if include_rowid else None,
        "values": values,
    }
    row_hash = stable_json_hash(row_core)
    return {
        **row_core,
        "row_hash": row_hash,
        "locator": locator,
        "citation_text": f"SQLite row {row_core['rowid'] if include_rowid else row_hash[:12]}",
    }


def is_sqlite_text_type(declared_type: str) -> bool:
    """Whether a column declared so holds text by default: TEXT affinity (declared type contains CHAR,
    CLOB or TEXT, https://www.sqlite.org/datatype3.html section 3.1) or no declared type."""
    declared = declared_type.upper()
    return not declared or any(token in declared for token in ("CHAR", "CLOB", "TEXT"))


def sqlite_text_only_sql(column: str) -> str:
    """SELECT term of ``column`` that is NULL unless the value's own storage class is text.

    SQLite keeps text in a column of any declared type (https://www.sqlite.org/datatype3.html section 3);
    ``typeof`` reads the record header only, so blobs are not loaded.
    """
    quoted = quote_sqlite_identifier(column)
    return f"CASE WHEN typeof({quoted}) = 'text' THEN {quoted} END AS {quoted}"


def sqlite_holds_text(connection: sqlite3.Connection, table: str, columns: Sequence[str], *, max_rows: int | None = None) -> bool:
    """Whether one of the first ``max_rows`` rows (``None``: any row) has a text value in ``columns``."""
    quoted = [quote_sqlite_identifier(column) for column in columns]
    source = quote_sqlite_identifier(table)
    if max_rows is not None:
        source = f"(SELECT {', '.join(quoted)} FROM {source} LIMIT {int(max_rows)})"
    types = ", ".join(f"typeof({column})" for column in quoted)
    return connection.execute(f"SELECT 1 FROM {source} WHERE 'text' IN ({types}) LIMIT 1").fetchone() is not None


def decode_sqlite_text(raw: bytes) -> str:
    """``text_factory`` of a keyword search: one damaged text value must not end the search."""
    return raw.decode("utf-8", "replace")


def quote_sqlite_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def escape_sqlite_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def sqlite_number(value: float | None) -> int | float | str | None:
    """``value``; the stored infinities, which JSON has no number for, as ``Infinity`` or ``-Infinity``."""
    if value in (math.inf, -math.inf):
        return "Infinity" if value > 0 else "-Infinity"
    return value


def sqlite_preview_value(value: object, *, max_length: int = 240) -> object:
    if isinstance(value, bytes):
        preview = value[:64].hex()
        return {"type": "blob", "size": len(value), "hex_preview": preview, "truncated": len(value) > 64}
    if value is None or isinstance(value, (int, float)):
        return sqlite_number(value)
    text = str(value)
    return text if len(text) <= max_length else text[:max_length] + "...[truncated]"
