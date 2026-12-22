"""One page of a SQLite table and its proof manifest."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

from fastapi import HTTPException

from ..constants import (
    SQLITE_PREVIEW_COLUMN_LIMIT,
    SQLITE_TABLE_PAGE_MAX_ROWS,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..helpers import stable_payload_sha256
from ..viewer_core import viewer_workflow_reportability_decision
from .database import (
    escape_sqlite_like,
    list_sqlite_tables,
    quote_sqlite_identifier,
    sqlite_preview_value,
)
from .report_grade import (
    build_sqlite_viewer_report_grade_validation_plan,
    sqlite_viewer_core_accuracy_gates,
)
from .row_locator import (
    sqlite_primary_key_values,
    sqlite_row_review_note_citation,
    sqlite_row_source_viewer_locator,
    sqlite_table_query_core,
    sqlite_table_query_hash,
)
from .viewer_snapshot import _sqlite_interrupted, open_sqlite_viewer_snapshot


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
            tables = set(list_sqlite_tables(connection))
            if table not in tables:
                raise HTTPException(status_code=404, detail="table not found in SQLite database")
            quoted_table = quote_sqlite_identifier(table)
            column_rows = connection.execute(f"PRAGMA table_info({quoted_table})").fetchall()
            all_columns = [str(row["name"]) for row in column_rows]
            if not all_columns:
                raise HTTPException(status_code=400, detail="table has no readable columns")
            selected_columns = all_columns[:SQLITE_PREVIEW_COLUMN_LIMIT]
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
            select_clause = ", ".join(quote_sqlite_identifier(column) for column in selected_columns)
            count_row = connection.execute(f"SELECT COUNT(*) AS count FROM {quoted_table}{where_sql}", params).fetchone()
            total = int(count_row["count"] or 0)
            page_params = [*params, limit, offset]
            primary_key_columns = [
                str(row["name"])
                for row in sorted(column_rows, key=lambda item: int(item["pk"] or 0))
                if int(row["pk"] or 0) > 0
            ]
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
            rowid_available = True
            try:
                row_cursor = connection.execute(
                    f"SELECT rowid AS __rapid_source_rowid, {select_clause} FROM {quoted_table}{where_sql}{order_sql} LIMIT ? OFFSET ?",
                    page_params,
                )
            except sqlite3.DatabaseError as exc:
                if _sqlite_interrupted(exc):
                    raise
                rowid_available = False
                row_cursor = connection.execute(
                    f"SELECT {select_clause} FROM {quoted_table}{where_sql}{order_sql} LIMIT ? OFFSET ?",
                    page_params,
                )
            rows = []
            for index, row in enumerate(row_cursor, start=1):
                row_number = offset + index
                values = {column: sqlite_preview_value(row[column]) for column in selected_columns}
                locator = sqlite_row_source_viewer_locator(
                    source_path=source_path,
                    table=table,
                    row_number=row_number,
                    rowid=row["__rapid_source_rowid"] if rowid_available else "",
                    primary_key_values=sqlite_primary_key_values(values, primary_key_columns),
                    column="",
                    offset=offset,
                    limit=limit,
                    query_hash=query_hash,
                    source_context="page",
                )
                rows.append(
                    {
                        "row_number": row_number,
                        "rowid": row["__rapid_source_rowid"] if rowid_available else "",
                        "primary_key_values": sqlite_primary_key_values(values, primary_key_columns),
                        "values": values,
                        "source_viewer_locator": locator,
                        "sqlite_row_locator": locator,
                        "review_note_citation": sqlite_row_review_note_citation(locator),
                    }
                )
    except sqlite3.DatabaseError as exc:
        raise HTTPException(status_code=400, detail=f"SQLite table page failed: {exc}") from exc
    next_offset = offset + len(rows)
    has_next = next_offset < total
    page_manifest = build_sqlite_table_page_manifest(
        source_path=source_path,
        table=table,
        columns=selected_columns,
        rows=rows,
        offset=offset,
        limit=limit,
        total=total,
        where_column=where_column,
        where_contains=where_contains,
        order_by=order_by,
        descending=descending,
    )
    validation_plan = build_sqlite_viewer_report_grade_validation_plan(
        context="sqlite-table-page",
        source_path=source_path,
        database_metadata={"page_size": "", "page_count": "", "freelist_count": ""},
        tables=[{"name": table, "columns": selected_columns, "rows": rows, "column_count": len(all_columns)}],
        page_manifest=page_manifest,
        pagination_api=True,
        restricted_where_contains=bool(where_column and where_contains is not None),
    )
    core_accuracy_gates = sqlite_viewer_core_accuracy_gates(
        source_path=source_path,
        database_metadata={"page_size": "", "page_count": ""},
        tables=[{"name": table, "columns": selected_columns, "rows": rows, "column_count": len(all_columns)}],
        page_manifest=page_manifest,
        validation_plan=validation_plan,
    )
    return {
        "command": "source-sqlite-table",
        "sqlite_snapshot": provenance,
        "profile_version": "sqlite-table-page-v1",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite"]],
        "path": str(source_path),
        "name": source_path.name,
        "table": table,
        "columns": selected_columns,
        "column_count": len(all_columns),
        "primary_key_columns": primary_key_columns,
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
        "sqlite_table_page_manifest": page_manifest,
        "sqlite_table_page_manifest_hash": page_manifest["manifest_hash"],
        "sqlite_viewer_report_grade_validation_plan": validation_plan,
        "sqlite_viewer_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "order_by": {
            "column": order_by or "",
            "direction": "desc" if order_by and descending else ("asc" if order_by else ""),
        },
        "read_only": True,
        "copy_safe_citation": {
            "text": (
                f"Source={source_path.name}; sqlite_table={table}; offset={offset}; limit={limit}; "
                f"returned={len(rows)}; where={where_column or ''}:{where_contains or ''}; query_hash={page_manifest['query_hash']}"
            ),
            "redacts_full_path": True,
        },
        "reportability_decision": viewer_workflow_reportability_decision(
            item_number=54,
            component="sqlite-table-page-viewer",
            blockers=[
                "trusted-sqlite-query-schema-diff-required-before-court-use",
                "deleted-row-and-wal-recovery-not-implemented-in-viewer",
                "export-selected-rows-workflow-not-implemented",
            ],
            controls={
                "read_only": True,
                "offset_pagination": True,
                "restricted_where_contains": True,
                "arbitrary_sql_allowed": False,
                "max_page_rows": SQLITE_TABLE_PAGE_MAX_ROWS,
                "sqlite_table_page_manifest_hash": page_manifest["manifest_hash"],
                "row_hash_count": page_manifest["row_hash_count"],
                "sqlite_viewer_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
                "sqlite_viewer_report_grade_ready_slot_count": validation_plan["ready_slot_count"],
                "sqlite_viewer_report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
            },
        ),
        "core_accuracy_gates": core_accuracy_gates,
    }


def build_sqlite_table_page_manifest(
    *,
    source_path: Path,
    table: str,
    columns: Sequence[str],
    rows: Sequence[Mapping[str, object]],
    offset: int,
    limit: int,
    total: int,
    where_column: str | None,
    where_contains: str | None,
    order_by: str | None,
    descending: bool,
) -> dict[str, object]:
    row_entries: list[dict[str, object]] = []
    for row in rows:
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
        row_entries.append(
            {
                **row_core,
                "row_hash": stable_payload_sha256(row_core),
                "review_note_citation": row.get("review_note_citation")
                if isinstance(row.get("review_note_citation"), Mapping)
                else {},
            }
        )
    query_core = sqlite_table_query_core(
        table=table,
        columns=columns,
        offset=offset,
        limit=limit,
        where_column=where_column,
        where_contains=where_contains,
        order_by=order_by,
        descending=descending,
    )
    manifest_core: dict[str, object] = {
        "manifest_version": "sqlite-table-page-proof-manifest-v1",
        "item_number": 54,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["sqlite"]],
        "path": str(source_path),
        "table": table,
        "query": query_core,
        "query_hash": stable_payload_sha256(query_core),
        "total": total,
        "returned": len(rows),
        "row_hash_count": sum(1 for row in row_entries if row.get("row_hash")),
        "rows": row_entries,
        "source_viewer_locator": {
            "viewer": "source-sqlite-table",
            "path": str(source_path),
            "table": table,
            "offset": offset,
            "limit": limit,
            "open_action": "open-sqlite-table-page",
        },
        "blockers": [
            "trusted-sqlite-query-schema-diff-required-before-court-use",
            "deleted-row-and-wal-recovery-not-implemented-in-viewer",
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}
