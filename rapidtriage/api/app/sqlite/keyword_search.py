"""Keyword search over the text columns of a SQLite file."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import SQLITE_PREVIEW_COLUMN_LIMIT
from ..helpers import optional_int_for_api, stable_payload_sha256
from ..search import snippet_around
from .database import list_sqlite_tables, quote_sqlite_identifier, sqlite_preview_value
from .row_locator import (
    sqlite_primary_key_values,
    sqlite_row_review_note_citation,
    sqlite_row_source_viewer_locator,
)
from .viewer_snapshot import _sqlite_interrupted, open_sqlite_viewer_snapshot

# WHY: one evidence SQLite VIEW that never yields a row must not hold the search budget; later tables still get scanned.
SQLITE_SEARCH_TABLE_SECONDS = 5.0


def search_sqlite_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
    row_scan_limit: int | None = None,
    resume_state: Mapping[str, object] | None = None,
) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
    matches: list[dict[str, object]] = []
    scanned_rows = 0
    scanned_tables = 0
    truncated_tables: list[str] = []
    skipped_tables: list[dict[str, object]] = []
    result_limit_reached = False
    next_resume_state: dict[str, object] | None = None
    effective_row_scan_limit = int(row_scan_limit or 0)
    resume_table = str((resume_state or {}).get("table") or "")
    resume_next_row_number = max(1, optional_int_for_api((resume_state or {}).get("next_row_number")) or 1)
    resume_consumed = not bool(resume_table)
    provenance: dict[str, object] = {}
    time_budget_exceeded = False

    def search_diagnostics() -> dict[str, object]:
        truncated = bool(truncated_tables) or result_limit_reached
        return {
            "sqlite_scanned_table_count": scanned_tables,
            "sqlite_scanned_row_count": scanned_rows,
            "sqlite_row_scan_limit": effective_row_scan_limit or None,
            "sqlite_scan_truncated": truncated,
            "sqlite_truncated_tables": truncated_tables[:10],
            "sqlite_skipped_tables": skipped_tables[:10],
            "sqlite_full_cursor_scan": not truncated,
            "sqlite_result_limit_reached": result_limit_reached,
            "sqlite_time_budget_exceeded": time_budget_exceeded,
            "sqlite_resume_state": next_resume_state,
            "sqlite_resume_requested": bool(resume_state),
            "sqlite_resume_consumed": resume_consumed,
            "sqlite_snapshot": provenance,
        }

    with open_sqlite_viewer_snapshot(source_path, provenance=provenance) as (connection, budget):
        tables: list[str] = []
        table_index = 0
        table = ""
        table_start_row_number = 1
        table_started_at = time.monotonic()
        next_row_number = 1
        try:
            tables = list_sqlite_tables(connection)
            for table_index, table in enumerate(tables):
                if len(matches) >= limit:
                    break
                table_start_row_number = 1
                if resume_table and not resume_consumed:
                    if table != resume_table:
                        continue
                    table_start_row_number = resume_next_row_number
                    resume_consumed = True
                next_row_number = table_start_row_number
                table_started_at = time.monotonic()
                quoted = quote_sqlite_identifier(table)
                column_rows = connection.execute(f"PRAGMA table_info({quoted})").fetchall()
                text_columns = [
                    str(row["name"])
                    for row in column_rows
                    if str(row["type"] or "").upper() in {"", "TEXT", "VARCHAR", "CHAR", "CLOB"}
                ][:SQLITE_PREVIEW_COLUMN_LIMIT]
                if not text_columns:
                    continue
                primary_key_columns = [
                    str(row["name"])
                    for row in sorted(column_rows, key=lambda item: int(item["pk"] or 0))
                    if int(row["pk"] or 0) > 0
                ]
                scanned_tables += 1
                scan_columns = [*text_columns, *[column for column in primary_key_columns if column not in text_columns]]
                select_clause = ", ".join(quote_sqlite_identifier(column) for column in scan_columns)
                table_offset = max(0, table_start_row_number - 1)
                try:
                    with budget.statement_limit(SQLITE_SEARCH_TABLE_SECONDS) as table_budget:
                        rowid_available = True
                        try:
                            query = f"SELECT rowid AS __rapid_source_rowid, {select_clause} FROM {quoted}"
                            params_list: list[object] = []
                            if effective_row_scan_limit > 0:
                                query += " LIMIT ?"
                                params_list.append(effective_row_scan_limit + 1)
                            elif table_offset:
                                query += " LIMIT -1"
                            if table_offset:
                                query += " OFFSET ?"
                                params_list.append(table_offset)
                            params = tuple(params_list)
                            row_cursor = connection.execute(query, params)
                        except sqlite3.DatabaseError as exc:
                            if _sqlite_interrupted(exc):
                                raise
                            rowid_available = False
                            query = f"SELECT {select_clause} FROM {quoted}"
                            params_list = []
                            if effective_row_scan_limit > 0:
                                query += " LIMIT ?"
                                params_list.append(effective_row_scan_limit + 1)
                            elif table_offset:
                                query += " LIMIT -1"
                            if table_offset:
                                query += " OFFSET ?"
                                params_list.append(table_offset)
                            params = tuple(params_list)
                            row_cursor = connection.execute(query, params)
                        try:
                            for page_row_index, row in enumerate(row_cursor, start=0):
                                row_number = table_start_row_number + page_row_index
                                if effective_row_scan_limit > 0 and page_row_index >= effective_row_scan_limit:
                                    truncated_tables.append(table)
                                    next_resume_state = {
                                        "table": table,
                                        "next_row_number": row_number,
                                        "reason": "sqlite-row-scan-limit",
                                        "scanned_row_count": scanned_rows,
                                        "match_count": len(matches),
                                    }
                                    break
                                scanned_rows += 1
                                next_row_number = row_number + 1
                                row_values = {column: sqlite_preview_value(row[column]) for column in scan_columns}
                                primary_key_values = sqlite_primary_key_values(row_values, primary_key_columns)
                                for column in text_columns:
                                    value = row[column]
                                    if value is None:
                                        continue
                                    text = str(value)
                                    lowered = text.lower()
                                    for keyword in keywords:
                                        offset = lowered.find(keyword)
                                        if offset >= 0:
                                            query_hash = stable_payload_sha256(
                                                {
                                                    "table": table,
                                                    "columns": text_columns,
                                                    "mode": "source-search",
                                                    "keyword": keyword,
                                                    "row_scan_limit": effective_row_scan_limit or "unbounded",
                                                    "row_start_number": table_start_row_number,
                                                }
                                            )
                                            sqlite_locator = sqlite_row_source_viewer_locator(
                                                source_path=source_path,
                                                table=table,
                                                row_number=row_number,
                                                rowid=row["__rapid_source_rowid"] if rowid_available else "",
                                                primary_key_values=primary_key_values,
                                                column=column,
                                                offset=max(row_number - 1, 0),
                                                limit=row_scan_limit,
                                                query_hash=query_hash,
                                                source_context="source-search",
                                            )
                                            matches.append(
                                                {
                                                    "keyword": keyword,
                                                    "line": f"{table}:{row_number}",
                                                    "offset": offset,
                                                    "snippet": snippet_around(text, offset, len(keyword), context=context),
                                                    "table": table,
                                                    "column": column,
                                                    "row_number": row_number,
                                                    "rowid": row["__rapid_source_rowid"] if rowid_available else "",
                                                    "primary_key_values": primary_key_values,
                                                    "source_viewer_locator": sqlite_locator,
                                                    "sqlite_row_locator": sqlite_locator,
                                                    "review_note_citation": sqlite_row_review_note_citation(sqlite_locator),
                                                }
                                            )
                                            if len(matches) >= limit:
                                                result_limit_reached = True
                                                next_resume_state = {
                                                    "table": table,
                                                    "next_row_number": row_number + 1,
                                                    "reason": "result-limit",
                                                    "scanned_row_count": scanned_rows,
                                                    "match_count": len(matches),
                                                    "rowid": row["__rapid_source_rowid"] if rowid_available else "",
                                                }
                                                return matches, True, search_diagnostics()
                                            break
                        finally:
                            # A mid-iteration cursor keeps the snapshot file locked on
                            # Windows and breaks tempdir cleanup; always finalize it.
                            row_cursor.close()
                except sqlite3.OperationalError as exc:
                    if not (_sqlite_interrupted(exc) and budget.request.reason is None and table_budget.reason is not None):
                        raise
                    truncated_tables.append(table)
                    if next_row_number > table_start_row_number:
                        # WHY: a table still returning evidence rows is not dropped; the SQLite search stops here and
                        # the resume state continues this table from its next row.
                        next_resume_state = {
                            "table": table,
                            "next_row_number": next_row_number,
                            "reason": "sqlite-table-time-budget",
                            "scanned_row_count": scanned_rows,
                            "match_count": len(matches),
                        }
                        break
                    # WHY: a runaway evidence SQLite VIEW that returned no row is skipped and disclosed so the remaining tables are still searched.
                    skipped_tables.append(
                        {
                            "table": table,
                            "reason": "sqlite-table-time-budget",
                            "next_row_number": next_row_number,
                            "time_budget_seconds": SQLITE_SEARCH_TABLE_SECONDS,
                        }
                    )
        except sqlite3.OperationalError as exc:
            if not (table and _sqlite_interrupted(exc) and budget.request.reason is not None):
                raise
            # WHY: an evidence SQLite VIEW can stall a search; keep the rows already matched and resume from this row.
            time_budget_exceeded = True
            truncated_tables.append(table)
            resume_at: tuple[str, int] | None = (table, next_row_number)
            # WHY: a table that had most of the request budget and yielded no row would pin the resume point
            # forever; skip it (disclosed) so the evidence in later tables is still reached.
            if next_row_number == table_start_row_number and (
                time.monotonic() - table_started_at >= budget.request.seconds / 2
            ):
                skipped_tables.append({"table": table, "reason": "sqlite-time-budget", "next_row_number": next_row_number})
                later_tables = tables[table_index + 1 :]
                resume_at = (later_tables[0], 1) if later_tables else None
            # WHY: the time-budget point is past any earlier row-scan-limit point, so no SQLite table is rescanned on resume.
            next_resume_state = (
                {
                    "table": resume_at[0],
                    "next_row_number": resume_at[1],
                    "reason": "sqlite-time-budget",
                    "scanned_row_count": scanned_rows,
                    "match_count": len(matches),
                }
                if resume_at
                else None
            )
    return matches, bool(truncated_tables), search_diagnostics()
