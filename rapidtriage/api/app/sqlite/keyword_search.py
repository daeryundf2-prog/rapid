"""Keyword search over the text values of a SQLite file."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ....core.docs.redaction import MASKED_CELL_SNIPPET, MaskedText, mask_shown_value
from ....core.source_reader.sqlite_tables import (
    decode_sqlite_text,
    is_sqlite_text_type,
    quote_sqlite_identifier,
    sqlite_holds_text,
    sqlite_table_rowid_name,
)
from ....core.textnorm import (
    FoldedText,
    normalize_search_term,
    normalize_search_text,
)
from ..helpers import optional_int_for_api, stable_payload_sha256
from ..search import masked_snippet_around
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


@dataclass(frozen=True, slots=True)
class _TablePoint:
    """Where the scan of one table starts: a row, and in it the columns behind ``after_column`` ("" = all)."""

    table: str
    row_number: int = 1
    after_column: str = ""
    rowid: int | None = None

    @classmethod
    def from_state(cls, item: Mapping[str, object]) -> _TablePoint:
        key = item.get("rowid")
        return cls(
            str(item["table"]),
            max(1, optional_int_for_api(item.get("next_row_number")) or 1),
            str(item.get("after_column") or ""),
            key if type(key) is int and -(2**63) <= key < 2**63 else None,
        )

    def as_state(self) -> dict[str, object]:
        state: dict[str, object] = {"table": self.table, "next_row_number": self.row_number}
        if self.after_column:
            state["after_column"] = self.after_column
        if self.rowid is not None:
            state["rowid"] = self.rowid
        return state


def _scan_plan(
    tables: Sequence[str], resume_state: Mapping[str, object] | None
) -> tuple[list[_TablePoint], list[_TablePoint], bool]:
    """``(started, unread, found)``: tables to continue, tables to read whole, and whether all named tables exist.

    A resume state continues ``table`` and each of ``pending_tables`` at its next row, then every table from
    ``next_table`` on (``None``: no other table is left). Without a ``next_table`` key the tables behind
    ``table`` are all unread.
    """
    resume = resume_state or {}
    if not resume.get("table"):
        return [], [_TablePoint(table) for table in tables], True
    pending = resume.get("pending_tables")
    starts = {
        str(item["table"]): _TablePoint.from_state(item)
        for item in [resume, *(pending if isinstance(pending, list) else [])]
    }
    positions = {table: index for index, table in enumerate(tables)}
    if "next_table" in resume:
        first_unread = positions.get(resume["next_table"], len(tables))
    else:
        first_unread = positions.get(resume["table"], len(tables)) + 1
    started = [starts[table] for table in tables if table in starts]
    unread = [_TablePoint(table) for table in tables[first_unread:] if table not in starts]
    return started, unread, len(started) == len(starts) and resume.get("next_table") in (None, *tables)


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
    cut_points: list[dict[str, object]] = field(default_factory=list)
    next_row_number: int = 1
    last_rowid: int | None = None

    def resume_point(self, point: _TablePoint, reason: str) -> dict[str, object]:
        return {
            **point.as_state(),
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
    columns: Sequence[str],
    typed_columns: Collection[str],
    first_column: int,
    primary_key_columns: Sequence[str],
    keywords: Sequence[str],
    context: int,
    row_scan_limit: int | None,
) -> Iterator[dict[str, object]]:
    """One match per column of ``row`` that holds a keyword (the first keyword found in it).

    A column in ``typed_columns`` (declared INTEGER, BLOB, ...) counts only where its value is text.
    """
    for column in columns[first_column:]:
        value = row[column]
        if value is None or (column in typed_columns and not isinstance(value, str)):
            continue
        text = str(value)
        folded = normalize_search_text(text)
        for keyword in keywords:
            needle = normalize_search_term(keyword)
            if needle not in folded:
                continue
            offset, end = next(FoldedText(text).find(needle))
            # WHY: evidence: the value is masked by what it holds, not by the name of the database file.
            masked = MaskedText(Path(), text)
            rowid = row["__rapid_source_rowid"] if rowid_available else ""
            primary_key_values = {name: mask_shown_value(sqlite_preview_value(row[name])) for name in primary_key_columns}
            query_hash = stable_payload_sha256(
                {
                    "table": table,
                    "columns": columns,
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
                "snippet": masked_snippet_around(masked, offset, end, context=context, hidden=MASKED_CELL_SNIPPET),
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
    start: _TablePoint,
    state: _SearchState,
    *,
    source_path: Path,
    keywords: Sequence[str],
    limit: int,
    context: int,
    row_scan_limit: int | None,
) -> bool:
    """Search one table from ``start``; ``True`` when the search stops here."""
    table = start.table
    quoted = quote_sqlite_identifier(table)
    column_rows = connection.execute(f"PRAGMA table_info({quoted})").fetchall()
    columns = [str(row["name"]) for row in column_rows]
    if not columns:
        return False
    typed_columns = {str(row["name"]) for row in column_rows if not is_sqlite_text_type(str(row["type"] or ""))}
    primary_key_columns = sqlite_primary_key_columns(column_rows)
    state.scanned_tables += 1
    scan_limit = int(row_scan_limit or 0)
    start_row_number = start.row_number
    resumed_column = columns.index(start.after_column) + 1 if start.after_column in columns else 0
    table_offset = max(0, start_row_number - 1)
    # Scan in table order so an interrupted rowid scan can seek past the last completed row.
    page_sql = " NOT INDEXED"
    params: list[object] = []
    if table_offset and start.rowid is not None and connection.execute(
        "SELECT 1 FROM sqlite_master WHERE name = ? AND type = 'table' AND sql LIKE 'CREATE TABLE %'", (table,),
    ).fetchone():
        if key := sqlite_table_rowid_name(connection, table):
            # A result limit can leave more columns of the same row to search.
            page_sql += f" WHERE {key} >= ?" if resumed_column else f" WHERE {key} > ?"
            params.append(start.rowid)
            table_offset = 0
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
            # WHY: most tables without a text type hold no text at all; SQLite tells that from the record headers of
            # the whole table, which costs less than reading its rows and is not cut at the row limit.
            if start_row_number == 1 and len(typed_columns) == len(columns) and not sqlite_holds_text(connection, table, columns):
                return False
            row_cursor, rowid_available = select_sqlite_rows(
                connection,
                columns,
                f"{quoted}{page_sql}",
                params,
                text_only=typed_columns.difference(primary_key_columns),
            )
            try:
                for page_row_index, row in enumerate(row_cursor):
                    row_number = start_row_number + page_row_index
                    if scan_limit > 0 and page_row_index >= scan_limit:
                        state.truncated_tables.append(table)
                        cut = _TablePoint(table, row_number, rowid=state.last_rowid)
                        state.cut_points.append(cut.as_state())
                        state.resume_state = state.resume_point(cut, "sqlite-row-scan-limit")
                        break
                    state.scanned_rows += 1
                    state.last_rowid = row[0] if rowid_available else None
                    state.next_row_number = row_number + 1
                    row_matches = _row_matches(
                        row,
                        source_path=source_path,
                        table=table,
                        row_number=row_number,
                        start_row_number=start_row_number,
                        rowid_available=rowid_available,
                        columns=columns,
                        typed_columns=typed_columns,
                        first_column=resumed_column if page_row_index == 0 else 0,
                        primary_key_columns=primary_key_columns,
                        keywords=keywords,
                        context=context,
                        row_scan_limit=row_scan_limit,
                    )
                    for match in row_matches:
                        state.matches.append(match)
                        if len(state.matches) >= limit:
                            state.result_limit_reached = True
                            rest_of_row = next(row_matches, None) is not None
                            stop = (
                                _TablePoint(table, row_number, str(match["column"]))
                                if rest_of_row
                                else _TablePoint(table, row_number + 1)
                            )
                            state.resume_state = {
                                **state.resume_point(stop, "result-limit"),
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
            point = _TablePoint(table, state.next_row_number, rowid=state.last_rowid)
            state.resume_state = state.resume_point(point, "sqlite-table-time-budget")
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
    resume_consumed = not (resume_state or {}).get("table")
    provenance: dict[str, object] = {}

    with open_sqlite_viewer_snapshot(source_path, provenance=provenance) as (connection, budget):
        connection.text_factory = decode_sqlite_text
        started: list[_TablePoint] = []
        plan: list[_TablePoint] = []
        plan_index = 0
        start: _TablePoint | None = None
        stopped = False
        table_started_at = time.monotonic()
        try:
            started, unread, resume_consumed = _scan_plan(list_sqlite_tables(connection), resume_state)
            plan = [*started, *unread]
            for plan_index, start in enumerate(plan):
                if len(state.matches) >= limit:
                    break
                state.next_row_number = start.row_number
                state.last_rowid = None
                table_started_at = time.monotonic()
                stopped = _search_table(
                    connection,
                    budget,
                    start,
                    state,
                    source_path=source_path,
                    keywords=keywords,
                    limit=limit,
                    context=context,
                    row_scan_limit=row_scan_limit,
                )
                if stopped:
                    break
        except sqlite3.OperationalError as exc:
            if not (start and _sqlite_interrupted(exc) and budget.request.reason is not None):
                raise
            # WHY: an evidence SQLite VIEW can stall a search; keep the rows already matched and resume from this row.
            state.time_budget_exceeded = True
            state.truncated_tables.append(start.table)
            no_row_read = state.next_row_number == start.row_number
            resume_at: _TablePoint | None = start if no_row_read else _TablePoint(start.table, state.next_row_number, rowid=state.last_rowid)
            # WHY: a table that had most of the request budget and yielded no row would pin the resume point
            # forever; skip it (disclosed) so the evidence in later tables is still reached.
            if no_row_read and time.monotonic() - table_started_at >= budget.request.seconds / 2:
                state.skipped_tables.append(
                    {"table": start.table, "reason": "sqlite-time-budget", "next_row_number": state.next_row_number}
                )
                plan_index += 1
                resume_at = plan[plan_index] if plan_index < len(plan) else None
            if resume_at is not None:
                stopped = True
                state.resume_state = state.resume_point(resume_at, "sqlite-time-budget")
    if state.resume_state is not None:
        # WHY: every SQLite table cut at the row limit keeps its own next row; one shared point would drop the others' rows.
        rest = plan_index + 1 if stopped else len(plan)
        cut = state.cut_points if stopped else state.cut_points[:-1]
        later = plan[max(rest, len(started)) :]
        state.resume_state["pending_tables"] = [*cut, *(point.as_state() for point in plan[rest : len(started)])]
        state.resume_state["next_table"] = later[0].table if later else None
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
