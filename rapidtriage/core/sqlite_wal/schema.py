"""Database header, schema table and root-page column mapping."""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
from pathlib import Path

from .constants import SQLITE_DATABASE_HEADER_SIZE, SQLITE_TEXT_ENCODINGS


def sqlite_schema_rootpage_map(schema_profile: dict[str, object]) -> dict[int, dict[str, object]]:
    if schema_profile.get("status") != "parsed":
        return {}
    tables = schema_profile.get("tables")
    if not isinstance(tables, list):
        return {}
    rootpages = {}
    for table in tables:
        if not isinstance(table, dict):
            continue
        rootpage = table.get("rootpage")
        if isinstance(rootpage, int) and rootpage > 0:
            rootpages[rootpage] = table
    return rootpages


def sqlite_cell_schema_mapping(cell: dict[str, object], table: dict[str, object]) -> dict[str, object]:
    columns = table.get("columns")
    record_profile = cell.get("record_profile")
    if not isinstance(columns, list) or not isinstance(record_profile, dict):
        return {"status": "unavailable"}
    values = record_profile.get("values_preview")
    serial_types = record_profile.get("serial_types")
    if not isinstance(values, list) or not isinstance(serial_types, list):
        return {"status": "record-values-unavailable", "table_name": table.get("name")}
    # WHY: SQLite file format 2.3: only a sole INTEGER PRIMARY KEY is an alias of the rowid; in every other key a
    # NULL is the stored value.
    keys = [column for column in columns if isinstance(column, dict) and column.get("primary_key")]
    rowid_alias = keys[0] if not table.get("indexed_primary_key") and len(keys) == 1 and str(keys[0].get("type") or "").upper() == "INTEGER" else None
    mapped_columns = []
    for index, column in enumerate(columns):
        if not isinstance(column, dict):
            continue
        value_preview = values[index] if index < len(values) and isinstance(values[index], dict) else {"status": "missing"}
        serial_type = serial_types[index] if index < len(serial_types) and isinstance(serial_types[index], dict) else {"status": "missing"}
        mapped = {
            "column_index": index,
            "name": column.get("name"),
            "declared_type": column.get("type"),
            "primary_key": bool(column.get("primary_key")),
            "serial_type": serial_type,
            "value_preview": value_preview,
        }
        if column is rowid_alias and value_preview.get("type") == "null" and "rowid" in cell:
            mapped["rowid_alias_value"] = cell.get("rowid")
        mapped_columns.append(mapped)
    return {
        "status": "mapped",
        "table_name": table.get("name"),
        "table_rootpage": table.get("rootpage"),
        "column_count": len(columns),
        "record_value_count": len(values),
        "columns": mapped_columns,
        "anomalies": [] if len(values) == len(columns) else ["record-column-count-mismatch"],
    }


def sqlite_database_header_profile(database_path: Path) -> dict[str, object]:
    profile: dict[str, object] = {
        "profile_version": "sqlite-database-header-profile-v1",
        "database_path": str(database_path),
        "status": "unavailable",
    }
    try:
        with database_path.open("rb") as handle:
            header = handle.read(SQLITE_DATABASE_HEADER_SIZE)
    except OSError as exc:
        return {**profile, "status": "io-error", "error": str(exc)}
    return {**profile, **sqlite_header_fields(header)}


def sqlite_header_fields(header: bytes) -> dict[str, object]:
    """Status and fields of the 100-byte database header at the start of page 1."""
    if len(header) < SQLITE_DATABASE_HEADER_SIZE:
        return {"status": "short-header", "header_size_bytes": len(header)}
    if header[:16] != b"SQLite format 3\x00":
        return {"status": "not-sqlite", "header_magic_sha256": hashlib.sha256(header[:16]).hexdigest()}
    page_size_raw = int.from_bytes(header[16:18], "big")
    page_size = 65536 if page_size_raw == 1 else page_size_raw
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        return {"status": "invalid-page-size", "page_size": page_size}
    return {
        "status": "parsed",
        "page_size": page_size,
        "write_version": header[18],
        "read_version": header[19],
        "reserved_space_bytes": header[20],
        "database_size_pages": int.from_bytes(header[28:32], "big"),
        "first_freelist_trunk_page": int.from_bytes(header[32:36], "big"),
        "total_freelist_pages": int.from_bytes(header[36:40], "big"),
        "schema_cookie": int.from_bytes(header[40:44], "big"),
        "schema_format_number": int.from_bytes(header[44:48], "big"),
        "text_encoding": int.from_bytes(header[56:60], "big"),
        "user_version": int.from_bytes(header[60:64], "big"),
        "application_id": int.from_bytes(header[68:72], "big"),
    }


def sqlite_header_text_encoding(header_fields: dict[str, object]) -> str:
    """Codec of all text in the database; 0 (no schema written yet) and an unreadable header mean UTF-8."""
    return SQLITE_TEXT_ENCODINGS.get(int(header_fields.get("text_encoding") or 0), "utf-8")


def sqlite_schema_profile(database_path: Path) -> dict[str, object]:
    profile: dict[str, object] = {
        "profile_version": "sqlite-schema-profile-v1",
        "database_path": str(database_path),
        "status": "unavailable",
        "tables": [],
        "indexes": [],
        "views": [],
        "triggers": [],
    }
    try:
        with contextlib.closing(
            sqlite3.connect(f"{database_path.as_uri()}?mode=ro&immutable=1", uri=True)
        ) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                """
                SELECT type, name, tbl_name, rootpage, sql
                FROM sqlite_schema
                WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!'
                ORDER BY type, name
                """
            ).fetchall()
            tables = []
            indexes = []
            views = []
            triggers = []
            for row in rows:
                entry = {
                    "name": row["name"],
                    "table_name": row["tbl_name"],
                    "rootpage": row["rootpage"],
                    "sql_sha256": hashlib.sha256((row["sql"] or "").encode("utf-8", "surrogatepass")).hexdigest(),
                }
                if row["type"] == "table":
                    entry["columns"] = sqlite_table_columns(connection, row["name"])
                    entry["indexed_primary_key"] = bool(connection.execute(
                        "SELECT 1 FROM pragma_index_list(?) WHERE origin='pk'", (row["name"],)
                    ).fetchone())
                    tables.append(entry)
                elif row["type"] == "index":
                    indexes.append(entry)
                elif row["type"] == "view":
                    views.append(entry)
                elif row["type"] == "trigger":
                    triggers.append(entry)
            profile.update(
                {
                    "status": "parsed",
                    "table_count": len(tables),
                    "index_count": len(indexes),
                    "view_count": len(views),
                    "trigger_count": len(triggers),
                    "tables": tables,
                    "indexes": indexes,
                    "views": views,
                    "triggers": triggers,
                }
            )
    except sqlite3.Error as exc:
        profile.update({"status": "sqlite-error", "error": str(exc)})
    except OSError as exc:
        profile.update({"status": "io-error", "error": str(exc)})
    return profile


def sqlite_table_columns(connection: sqlite3.Connection, table_name: str) -> list[dict[str, object]]:
    quoted_name = '"' + table_name.replace('"', '""') + '"'
    # WHY: a SQLite record holds a value for each STORED generated column (hidden 3) but none for a VIRTUAL one (hidden 2),
    # and table_info lists neither, so its positions shift from the first STORED column on.
    rows = connection.execute(f"PRAGMA table_xinfo({quoted_name})").fetchall()
    return [
        {
            "cid": row["cid"],
            "name": row["name"],
            "type": row["type"],
            "notnull": bool(row["notnull"]),
            "default_value": row["dflt_value"],
            "primary_key": bool(row["pk"]),
        }
        for row in rows
        if row["hidden"] != 2
    ]
