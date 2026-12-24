"""Read what is left of a damaged SQLite database, and say what was not read.

SQLite ends a query at the first damaged page, so one bad page hid every row of its table, also the rows
stored after it. A collector that reads evidence inside :func:`source_damage_sink` gets a private copy of
the readable rows instead (:func:`readable_copy`), and the sink gets one note per damaged database.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import closing, contextmanager
from pathlib import Path

DamageSink = Callable[[Path, str], None]
# WHY: bounds the row ids tried between the readable evidence rows before and after the damage of one table.
MAX_GAP_PROBES = 256
_CHECK_MESSAGES = 100
_SQLITE_CORRUPT = 11

_state = threading.local()


@contextmanager
def source_damage_sink(sink: DamageSink) -> Iterator[None]:
    """Route the damage notes of the databases this thread opens to ``sink`` as ``(source, Korean reason)``."""
    previous = current_damage_sink()
    _state.sink = sink
    try:
        yield
    finally:
        _state.sink = previous


def current_damage_sink() -> DamageSink | None:
    return getattr(_state, "sink", None)


def has_damaged_pages(connection: sqlite3.Connection) -> bool:
    """Whether a table or index of the database has a page that cannot be read as SQLite wrote it."""
    try:
        with closing(connection.execute(f"PRAGMA quick_check({_CHECK_MESSAGES})")) as messages:
            # WHY: SQLite database format: "Tree" names a table or index b-tree; unused or free pages hold no rows.
            return any(line.startswith("Tree ") for (message,) in messages for line in str(message).splitlines())
    except sqlite3.DatabaseError as exc:
        return (getattr(exc, "sqlite_errorcode", 0) or 0) & 0xFF == _SQLITE_CORRUPT


def readable_copy(source: Path, options: str, target: Path) -> list[str]:
    """Copy every readable row of ``source`` (opened with the URI ``options``) to the new database ``target``; a Korean note per damaged table.

    Tables keep their column names, types and row ids. Indexes and constraints are left out: SQLite would
    refuse a damaged row that breaks one. Raises ``sqlite3.DatabaseError`` when the table list is unreadable.
    """
    notes: list[str] = []
    with closing(sqlite3.connect(f"{source.as_uri()}?{options}", uri=True, isolation_level=None)) as connection:
        # WHY: SQLite refuses to commit a transaction that met damaged evidence pages, so each copied stretch is its own.
        connection.execute("ATTACH DATABASE ? AS readable", (str(target),))
        connection.execute("PRAGMA readable.synchronous=OFF").close()
        objects = connection.execute("SELECT type, name, sql FROM main.sqlite_master").fetchall()
        for kind, name, sql in objects:
            if kind != "table" or name.startswith("sqlite_") or str(sql).upper().startswith("CREATE VIRTUAL"):
                continue
            try:
                note = _TableCopy(connection, name, without_rowid="WITHOUT ROWID" in str(sql).upper()).run()
            except sqlite3.DatabaseError as exc:
                note = f"표 {name}: 읽지 못함({exc})"
            if note:
                notes.append(note)
    return notes


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _affinity(declared: str) -> str:
    """Type that converts stored values as ``declared`` does (SQLite datatypes, 3.1)."""
    declared = declared.upper()
    for affinity, parts in (("INTEGER", ("INT",)), ("TEXT", ("CHAR", "CLOB", "TEXT")), ("BLOB", ("BLOB",))):
        if any(part in declared for part in parts):
            return affinity
    if not declared:
        return "BLOB"
    return "REAL" if any(part in declared for part in ("REAL", "FLOA", "DOUB")) else "NUMERIC"


class _TableCopy:
    def __init__(self, connection: sqlite3.Connection, name: str, *, without_rowid: bool) -> None:
        self.connection = connection
        self.name = name
        self.source = f"main.{_quoted(name)}"
        self.target = f"readable.{_quoted(name)}"
        columns = connection.execute(f"PRAGMA main.table_xinfo({_quoted(name)})").fetchall()
        # WHY: SQLite schema format: hidden 2 is a column that is computed on reading and not stored; it stays empty.
        self.columns = [_quoted(column[1]) for column in columns if column[6] != 2]
        keys = [column for column in columns if column[5]]
        self.integer_key = (
            _quoted(keys[0][1]) if len(keys) == 1 and str(keys[0][2]).upper() == "INTEGER" and not without_rowid else ""
        )
        declared = ", ".join(
            f"{_quoted(column[1])} "
            f"{'INTEGER PRIMARY KEY' if _quoted(column[1]) == self.integer_key else _affinity(str(column[2]))}"
            for column in columns
        )
        connection.execute(f"CREATE TABLE {self.target} ({declared})")
        taken = {str(column[1]).lower() for column in columns}
        free = next((alias for alias in ("_rowid_", "rowid", "oid") if alias not in taken), "")
        self.rowid = "" if without_rowid else self.integer_key or free
        self.copied = 0
        self.lost = 0
        self.damaged = False

    def run(self) -> str:
        if not self.rowid:
            return self._copy_in_storage_order()
        first = self._scan("", descending=False)
        self._copy(first)
        if self.damaged:
            last = self._scan(f"WHERE {self.rowid} > {first[-1]}" if first else "", descending=True)
            self._copy(last)
            if first and last:
                self._fill_gap(first[-1], last[-1])
        if not self.damaged:
            return ""
        lost = f" 행 {self.lost:,}개는 값이 손상돼 읽지 못했습니다." if self.lost else ""
        return f"표 {self.name}: 손상된 부분을 건너뛰고 {self.copied:,}행을 읽음.{lost}"

    def _scan(self, where: str, *, descending: bool, limit: int = -1) -> list[int]:
        """Row ids in reading order up to the first damaged page."""
        found: list[int] = []
        order = "DESC" if descending else "ASC"
        query = f"SELECT {self.rowid} FROM {self.source} NOT INDEXED {where} ORDER BY {self.rowid} {order} LIMIT {limit}"
        try:
            with closing(self.connection.execute(query)) as rows:
                for (rowid,) in rows:
                    found.append(rowid)
        except sqlite3.DatabaseError:
            self.damaged = True
        return found

    def _fill_gap(self, low: int, high: int) -> None:
        """Rows between two damaged pages, found by trying row ids inside the unread range."""
        gaps = [(low, high)]
        for _ in range(MAX_GAP_PROBES):
            if not gaps:
                return
            low, high = gaps.pop(0)
            middle = (low + high) // 2
            if middle <= low:
                continue
            after = self._scan(f"WHERE {self.rowid} >= {middle} AND {self.rowid} < {high}", descending=False)
            before = self._scan(f"WHERE {self.rowid} > {low} AND {self.rowid} < {middle}", descending=True)
            self._copy(before)
            self._copy(after)
            gaps.append((low, before[-1] if before else middle))
            gaps.append((after[-1] if after else middle, high))

    def _copy(self, rowids: Sequence[int]) -> None:
        """Copy the rows of one readable stretch; a part that fails is halved down to the unreadable row."""
        if not rowids:
            return
        columns = ", ".join(self.columns)
        extra = "" if self.integer_key else f"{self.rowid}, "
        low, high = min(rowids[0], rowids[-1]), max(rowids[0], rowids[-1])
        try:
            cursor = self.connection.execute(
                f"INSERT INTO {self.target} ({extra}{columns}) SELECT {extra}{columns} FROM {self.source} NOT INDEXED "
                f"WHERE {self.rowid} BETWEEN {low} AND {high}"
            )
        except sqlite3.DatabaseError:
            self.damaged = True
            if len(rowids) == 1:
                self.lost += 1
                return
            half = len(rowids) // 2
            self._copy(rowids[:half])
            self._copy(rowids[half:])
        else:
            self.copied += cursor.rowcount

    def _copy_in_storage_order(self) -> str:
        """A table without row ids: its rows up to the first damaged page."""
        columns = ", ".join(self.columns)
        query = f"SELECT {columns} FROM {self.source}"
        readable = 0
        try:
            with closing(self.connection.execute(query)) as rows:
                for _row in rows:
                    readable += 1
        except sqlite3.DatabaseError:
            self.damaged = True
        self.connection.execute(f"INSERT INTO {self.target} ({columns}) {query} LIMIT {readable}")
        return f"표 {self.name}: 손상된 부분 앞의 {readable:,}행만 읽음." if self.damaged else ""
