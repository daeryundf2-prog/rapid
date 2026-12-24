"""Read-only SQLite snapshot whose queries run under a request time budget."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from fastapi import HTTPException

from ....core.search_index.engine import PROGRESS_OPCODES, Budget
from ....core.source_reader.sqlite_tables import quote_sqlite_identifier
from ....core.sqlite_snapshot import open_sqlite_snapshot

# WHY: one wall-clock cap for every query of a request, because an evidence SQLite VIEW runs on COUNT/SELECT.
SQLITE_VIEWER_BUDGET_SECONDS = 15.0
_SQLITE_INTERRUPT = getattr(sqlite3, "SQLITE_INTERRUPT", 9)


def _sqlite_interrupted(exc: sqlite3.Error) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if code is None:
        return str(exc) == "interrupted"
    return code == _SQLITE_INTERRUPT


def sqlite_column_rows(connection: sqlite3.Connection, table: str) -> list[sqlite3.Row]:
    """The columns of ``table``, generated ones included; a virtual table's hidden columns (1) are left out."""
    # WHY: PRAGMA table_info omits generated columns, which hold evidence values (SQLite pragma documentation).
    rows = connection.execute(f"PRAGMA table_xinfo({quote_sqlite_identifier(table)})").fetchall()
    return [row for row in rows if row["hidden"] != 1]


class SqliteViewerBudget:
    """Request-wide wall-clock budget plus an optional tighter cap on one statement."""

    def __init__(self, seconds: float) -> None:
        self.request = Budget(seconds)
        self.statement: Budget | None = None

    def expired(self) -> bool:
        return self.request.expired() or (self.statement is not None and self.statement.expired())

    @contextmanager
    def statement_limit(self, seconds: float) -> Iterator[Budget]:
        self.statement = Budget(seconds)
        try:
            yield self.statement
        finally:
            self.statement = None


@contextmanager
def open_sqlite_viewer_snapshot(
    source_path: Path, *, provenance: dict[str, object] | None = None
) -> Iterator[tuple[sqlite3.Connection, SqliteViewerBudget]]:
    """Read-only snapshot whose queries run under one request time budget.

    Counting or paging an evidence VIEW executes it, and a recursive CTE view
    never finishes; the progress handler interrupts the running statement so
    the request thread is released.
    """
    with open_sqlite_snapshot(source_path, provenance=provenance, recursive_views=True) as connection:
        seconds = SQLITE_VIEWER_BUDGET_SECONDS
        budget = SqliteViewerBudget(seconds)
        connection.set_progress_handler(lambda: 1 if budget.expired() else 0, PROGRESS_OPCODES)
        try:
            yield connection, budget
        except sqlite3.OperationalError as exc:
            if _sqlite_interrupted(exc) and budget.request.reason is not None:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"SQLite 조회를 시간 예산({seconds:g}초) 안에 끝내지 못해 중단했습니다. "
                        "끝나지 않는 VIEW나 매우 큰 테이블이 있을 수 있습니다."
                    ),
                ) from exc
            raise
