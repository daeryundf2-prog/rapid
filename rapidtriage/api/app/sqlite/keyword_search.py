"""Keyword search over the text columns of a SQLite file."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ....core.source_reader.sqlite_tables import quote_sqlite_identifier
from ..constants import SQLITE_PREVIEW_COLUMN_LIMIT
from ..helpers import optional_int_for_api, stable_payload_sha256
from ..search import snippet_around
from .database import (
    list_sqlite_tables,
    select_sqlite_rows,
    sqlite_preview_value,
    sqlite_primary_key_columns,
)
from .row_locator import (
    sqlite_row_review_note_citation,
    sqlite_row_source_viewer_locator,
)
from .viewer_snapshot import (
    SqliteViewerBudget,
    _sqlite_interrupted,
    open_sqlite_viewer_snapshot,
)

# WHY: one evidence SQLite VIEW that never yields a row must not hold the search budget; later tables still get scanned.
SQLITE_SEARCH_TABLE_SECONDS = 5.0


@dataclass(slots=True)
class _SearchState:
    """What one search has scanned and found, its position, and where a resumed request continues."""

    matches: list[dict[str, object]] = field(default_factory=list)
    scanned_rows: int = 0
    scanned_tables: int = 0
    truncated_tables: list[str] = field(default_factory=list)
    skipped_tables: list[dict[str, object]] = field(default_factory=list)
    result_limit_reached: bool = False
    time_budget_exceeded: bool = False
    resume_state: dict[str, object] | None = None
    table_start_row_number: int = 1
    next_row_number: int = 1

    def resume_point(self, table: str, next_row_number: int, reason: str) -> dict[str, object]:
        return {
            "table": table,
            "next_row_number": next_row_number,
            "reason": reason,
            "scanned_row_count": self.scanned_rows,
            "match_count": len(self.matches),
        }


def _row_matches(
    row: sqlite3.Row,
    *,
    source_path: Path,
    table: str,
    row_number: int,
    start_row_number: int,
    rowid_available: bool,
    text_columns: Sequence[str],
    primary_key_columns: Sequence[str],
    keywords: Sequence[str],
    context: int,
    row_scan_limit: int | None,
) -> Iterator[dict[str, object]]:
    """One match per text column of ``row`` that holds a keyword (the first keyword found in it)."""
    for column in text_columns:
        value = row[column]
        if value is None:
            continue
        text = str(value)
        lowered = text.lower()
        for keyword in keywords:
            offset = lowered.find(keyword)
            if offset < 0:
                continue
            rowid = row["__rapid_source_rowid"] if rowid_available else ""
            primary_key_values = {name: sqlite_preview_value(row[name]) for name in primary_key_columns}
            query_hash = stable_payload_sha256(
                {
                    "table": table,
                    "columns": text_columns,
                    "mode": "source-search",
                    "keyword": keyword,
                    "row_scan_limit": int(row_scan_limit or 0) or "unbounded",
                    "row_start_number": start_row_number,
                }
            )
            sqlite_locator = sqlite_row_source_viewer_locator(
                source_path=source_path,
                table=table,
                row_number=row_number,
                rowid=rowid,
                primary_key_values=primary_key_values,
                column=column,
                offset=max(row_number - 1, 0),
                limit=row_scan_limit,
                query_hash=query_hash,
                source_context="source-search",
            )
            yield {
                "keyword": keyword,
                "line": f"{table}:{row_number}",
                "offset": offset,
                "snippet": snippet_around(text, offset, len(keyword), context=context),
                "table": table,
                "column": column,
                "row_number": row_number,
                "rowid": rowid,
                "primary_key_values": primary_key_values,
                "source_viewer_locator": sqlite_locator,
                "sqlite_row_locator": sqlite_locator,
                "review_note_citation": sqlite_row_review_note_citation(sqlite_locator),
            }
            break


def _search_table(
    connection: sqlite3.Connection,
    budget: SqliteViewerBudget,
    table: str,
    state: _SearchState,
    *,
    source_path: Path,
    keywords: Sequence[str],
    limit: int,
    context: int,
    row_scan_limit: int | None,
) -> bool:
    """Search one table from ``state.table_start_row_number``; ``True`` when the search stops here."""
    quoted = quote_sqlite_identifier(table)
    column_rows = connection.execute(f"PRAGMA table_info({quoted})").fetchall()
    text_columns = [
        str(row["name"])
        for row in column_rows
        if str(row["type"] or "").upper() in {"", "TEXT", "VARCHAR", "CHAR", "CLOB"}
    ][:SQLITE_PREVIEW_COLUMN_LIMIT]
    if not text_columns:
        return False
    primary_key_columns = sqlite_primary_key_columns(column_rows)
    state.scanned_tables += 1
    scan_columns = [*text_columns, *[column for column in primary_key_columns if column not in text_columns]]
    scan_limit = int(row_scan_limit or 0)
    start_row_number = state.table_start_row_number
    table_offset = max(0, start_row_number - 1)
    page_sql = ""
    params: list[object] = []
    if scan_limit > 0:
        page_sql += " LIMIT ?"
        params.append(scan_limit + 1)
    elif table_offset:
        page_sql += " LIMIT -1"
    if table_offset:
        page_sql += " OFFSET ?"
        params.append(table_offset)
    try:
        with budget.statement_limit(SQLITE_SEARCH_TABLE_SECONDS) as table_budget:
            row_cursor, rowid_available = select_sqlite_rows(connection, scan_columns, f"{quoted}{page_sql}", params)
            try:
                for page_row_index, row in enumerate(row_cursor):
                    row_number = start_row_number + page_row_index
                    if scan_limit > 0 and page_row_index >= scan_limit:
                        state.truncated_tables.append(table)
                        state.resume_state = state.resume_point(table, row_number, "sqlite-row-scan-limit")
                        break
                    state.scanned_rows += 1
                    state.next_row_number = row_number + 1
                    for match in _row_matches(
                        row,
                        source_path=source_path,
                        table=table,
                        row_number=row_number,
                        start_row_number=start_row_number,
                        rowid_available=rowid_available,
                        text_columns=text_columns,
                        primary_key_columns=primary_key_columns,
                        keywords=keywords,
                        context=context,
                        row_scan_limit=row_scan_limit,
                    ):
                        state.matches.append(match)
                        if len(state.matches) >= limit:
                            state.result_limit_reached = True
                            state.resume_state = {
                                **state.resume_point(table, row_number + 1, "result-limit"),
                                "rowid": match["rowid"],
                            }
                            return True
            finally:
                # A mid-iteration cursor keeps the snapshot file locked on
                # Windows and breaks tempdir cleanup; always finalize it.
                row_cursor.close()
    except sqlite3.OperationalError as exc:
        if not (_sqlite_interrupted(exc) and budget.request.reason is None and table_budget.reason is not None):
            raise
        state.truncated_tables.append(table)
        if state.next_row_number > start_row_number:
            # WHY: a table still returning evidence rows is not dropped; the SQLite search stops here and
            # the resume state continues this table from its next row.
            state.resume_state = state.resume_point(table, state.next_row_number, "sqlite-table-time-budget")
            return True
        # WHY: a runaway evidence SQLite VIEW that returned no row is skipped and disclosed so the remaining tables are still searched.
        state.skipped_tables.append(
            {
                "table": table,
                "reason": "sqlite-table-time-budget",
                "next_row_number": state.next_row_number,
                "time_budget_seconds": SQLITE_SEARCH_TABLE_SECONDS,
            }
        )
    return False


def search_sqlite_file(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
    row_scan_limit: int | None = None,
    resume_state: Mapping[str, object] | None = None,
) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
    state = _SearchState()
    resume_table = str((resume_state or {}).get("table") or "")
    resume_next_row_number = max(1, optional_int_for_api((resume_state or {}).get("next_row_number")) or 1)
    resume_consumed = not bool(resume_table)
    provenance: dict[str, object] = {}

    with open_sqlite_viewer_snapshot(source_path, provenance=provenance) as (connection, budget):
        tables: list[str] = []
        table_index = 0
        table = ""
        table_started_at = time.monotonic()
        try:
            tables = list_sqlite_tables(connection)
            for table_index, table in enumerate(tables):
                if len(state.matches) >= limit:
                    break
                state.table_start_row_number = 1
                if resume_table and not resume_consumed:
                    if table != resume_table:
                        continue
                    state.table_start_row_number = resume_next_row_number
                    resume_consumed = True
                state.next_row_number = state.table_start_row_number
                table_started_at = time.monotonic()
                if _search_table(
                    connection,
                    budget,
                    table,
                    state,
                    source_path=source_path,
                    keywords=keywords,
                    limit=limit,
                    context=context,
                    row_scan_limit=row_scan_limit,
                ):
                    break
        except sqlite3.OperationalError as exc:
            if not (table and _sqlite_interrupted(exc) and budget.request.reason is not None):
                raise
            # WHY: an evidence SQLite VIEW can stall a search; keep the rows already matched and resume from this row.
            state.time_budget_exceeded = True
            state.truncated_tables.append(table)
            resume_at: tuple[str, int] | None = (table, state.next_row_number)
            # WHY: a table that had most of the request budget and yielded no row would pin the resume point
            # forever; skip it (disclosed) so the evidence in later tables is still reached.
            if state.next_row_number == state.table_start_row_number and (
                time.monotonic() - table_started_at >= budget.request.seconds / 2
            ):
                state.skipped_tables.append(
                    {"table": table, "reason": "sqlite-time-budget", "next_row_number": state.next_row_number}
                )
                later_tables = tables[table_index + 1 :]
                resume_at = (later_tables[0], 1) if later_tables else None
            # WHY: the time-budget point is past any earlier row-scan-limit point, so no SQLite table is rescanned on resume.
            state.resume_state = state.resume_point(*resume_at, "sqlite-time-budget") if resume_at else None
    truncated = bool(state.truncated_tables) or state.result_limit_reached
    return state.matches, truncated, {
        "sqlite_scanned_table_count": state.scanned_tables,
        "sqlite_scanned_row_count": state.scanned_rows,
        "sqlite_row_scan_limit": int(row_scan_limit or 0) or None,
        "sqlite_scan_truncated": truncated,
        "sqlite_truncated_tables": state.truncated_tables[:10],
        "sqlite_skipped_tables": state.skipped_tables[:10],
        "sqlite_full_cursor_scan": not truncated,
        "sqlite_result_limit_reached": state.result_limit_reached,
        "sqlite_time_budget_exceeded": state.time_budget_exceeded,
        "sqlite_resume_state": state.resume_state,
        "sqlite_resume_requested": bool(resume_state),
        "sqlite_resume_consumed": resume_consumed,
        "sqlite_snapshot": provenance,
    }
