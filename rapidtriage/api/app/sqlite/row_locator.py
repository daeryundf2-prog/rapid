"""Row locators, query hashes and review-note citations of SQLite rows."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..helpers import stable_payload_sha256
from .database import sqlite_preview_value


def sqlite_primary_key_values(values: Mapping[str, object], primary_key_columns: Sequence[str]) -> dict[str, object]:
    return {column: values.get(column, "") for column in primary_key_columns if column in values}


def sqlite_table_query_core(
    *,
    table: str,
    columns: Sequence[str],
    offset: int,
    limit: int,
    where_column: str | None,
    where_contains: str | None,
    order_by: str | None,
    descending: bool,
) -> dict[str, object]:
    return {
        "table": table,
        "columns": list(columns),
        "offset": offset,
        "limit": limit,
        "where_column": where_column or "",
        "where_contains_sha256": hashlib.sha256(str(where_contains or "").encode("utf-8", errors="replace")).hexdigest()
        if where_contains
        else "",
        "order_by": order_by or "",
        "descending": descending,
    }


def sqlite_table_query_hash(
    *,
    table: str,
    columns: Sequence[str],
    offset: int,
    limit: int,
    where_column: str | None,
    where_contains: str | None,
    order_by: str | None,
    descending: bool,
) -> str:
    return stable_payload_sha256(
        sqlite_table_query_core(
            table=table,
            columns=columns,
            offset=offset,
            limit=limit,
            where_column=where_column,
            where_contains=where_contains,
            order_by=order_by,
            descending=descending,
        )
    )


def sqlite_row_source_viewer_locator(
    *,
    source_path: Path | None,
    table: str,
    row_number: int,
    rowid: object,
    primary_key_values: Mapping[str, object],
    column: str,
    offset: int,
    limit: int,
    query_hash: str,
    source_context: str,
) -> dict[str, object]:
    path = str(source_path) if source_path is not None else ""
    payload: dict[str, object] = {
        "profile_version": "sqlite-row-source-viewer-locator-v1",
        "qc_prep_item": 11,
        "viewer": "source-sqlite-table",
        "source_path": path,
        "source_name": Path(path).name if path else "",
        "table": table,
        "row_number": row_number,
        "rowid": rowid if rowid is not None else "",
        "primary_key_values": dict(primary_key_values),
        "column": column,
        "offset": offset,
        "limit": limit,
        "query_hash": query_hash,
        "source_context": source_context,
        "endpoint": "/api/runs/{run_id}/source-sqlite-table",
        "open_action": "open-sqlite-row-in-source-viewer",
        "review_note_ready": True,
        "report_ready": False,
        "required_before_report": [
            "verify source database hash",
            "confirm row in source SQLite viewer",
            "attach reviewer status and note",
            "validate schema/query output with trusted sqlite3 or known-answer manifest",
        ],
        "commercial_grade_blockers": [
            "trusted-sqlite-query-schema-diff-required-before-court-use",
            "deleted-row-and-wal-recovery-not-implemented-in-viewer",
        ],
    }
    payload["locator_sha256"] = stable_payload_sha256(payload)
    return payload


def sqlite_row_review_note_citation(locator: Mapping[str, object]) -> dict[str, object]:
    text = (
        f"SQLite row citation: {locator.get('source_name') or 'source'} "
        f"table={locator.get('table')} row={locator.get('row_number')} "
        f"rowid={locator.get('rowid')} column={locator.get('column') or '*'} "
        f"query_hash={locator.get('query_hash')} locator={locator.get('locator_sha256')}"
    )
    return {
        "profile_version": "sqlite-row-review-note-citation-v1",
        "qc_prep_item": 11,
        "text": text,
        "source_viewer_locator": dict(locator),
        "tags": ["sqlite-row", "source-viewer-locator"],
        "ready_for_review_note": True,
        "ready_for_report": False,
    }


def sqlite_row_entry(
    row: sqlite3.Row,
    *,
    source_path: Path | None,
    table: str,
    columns: Sequence[str],
    primary_key_columns: Sequence[str],
    row_number: int,
    rowid_available: bool,
    offset: int,
    limit: int,
    query_hash: str,
    source_context: str,
) -> dict[str, object]:
    """One served row: bounded values, rowid, primary key and its locator and citation."""
    values = {column: sqlite_preview_value(row[column]) for column in columns}
    rowid = row["__rapid_source_rowid"] if rowid_available else ""
    primary_key_values = sqlite_primary_key_values(values, primary_key_columns)
    locator = sqlite_row_source_viewer_locator(
        source_path=source_path,
        table=table,
        row_number=row_number,
        rowid=rowid,
        primary_key_values=primary_key_values,
        column="",
        offset=offset,
        limit=limit,
        query_hash=query_hash,
        source_context=source_context,
    )
    return {
        "row_number": row_number,
        "rowid": rowid,
        "primary_key_values": primary_key_values,
        "values": values,
        "source_viewer_locator": locator,
        "sqlite_row_locator": locator,
        "review_note_citation": sqlite_row_review_note_citation(locator),
    }


def sqlite_row_manifest_entry(row: Mapping[str, object]) -> dict[str, object]:
    """A served row as a manifest lists it: its hashed core plus the review-note citation."""
    row_core = {
        "row_number": row.get("row_number"),
        "rowid": row.get("rowid", ""),
        "primary_key_values": row.get("primary_key_values")
        if isinstance(row.get("primary_key_values"), Mapping)
        else {},
        "values": row.get("values") if isinstance(row.get("values"), Mapping) else {},
        "source_viewer_locator": row.get("source_viewer_locator")
        if isinstance(row.get("source_viewer_locator"), Mapping)
        else {},
    }
    return {
        **row_core,
        "row_hash": stable_payload_sha256(row_core),
        "review_note_citation": row.get("review_note_citation")
        if isinstance(row.get("review_note_citation"), Mapping)
        else {},
    }
