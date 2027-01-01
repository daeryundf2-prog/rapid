"""FTS5 indexes of much text, tokenized by several SQLite connections at once.

FTS5 needs about one second per MB of text, nearly all of it for the trigram
index, and one connection uses one CPU core. Every worker therefore indexes its
rows (under their final rowids) in a database of its own; the finished
index segments are then copied into the empty tables of the case database.
A segment does not depend on the others, so the copy only renumbers it and
writes the list of segments and the row and token totals
(https://sqlite.org/fts5.html, "FTS5 Data Structures"; fts5_index.c).
"""

from __future__ import annotations

import os
import queue
import sqlite3
import threading
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

MAX_WORKERS = 4
MIN_TEXT_BYTES = 16 * 1024 * 1024
"""Text below this is indexed sooner by one connection than the worker databases are set up and copied."""
WORKER_CACHE_KIB = 16 * 1024
COPY_ROWS = 500

FTS5_FORMAT_VERSION = 4
AVERAGES_ROWID = 1
STRUCTURE_ROWID = 10
COOKIE_BYTES = 4
SEGMENT_SHIFT = 37
"""``%_data.id`` of a segment page: segment id << 37, then its doclist-index flag, height and page number."""


def parallel_index_workers(text_bytes: int) -> int:
    """Connections worth using for ``text_bytes`` of text; below 2, index in place."""
    return min(MAX_WORKERS, (os.cpu_count() or 1) - 1) if text_bytes >= MIN_TEXT_BYTES else 1


class FtsFormatError(ValueError):
    """The worker index is not in the one FTS5 layout this module copies."""


class _Segment(NamedTuple):
    segment_id: int
    first_page: int
    last_page: int


class ParallelTextIndex:
    """Fills the empty external-content ``tables`` of ``connection`` with the same rows: the rowid, then every column.

    Use as a context manager: :meth:`finish` copies the indexes, leaving early drops them.
    """

    def __init__(self, connection: sqlite3.Connection, tables: Sequence[str], *, scratch: Path, workers: int) -> None:
        """``scratch`` names the worker databases: ``<scratch>.<n>.tmp``."""
        self._connection = connection
        self._schemas: Mapping[str, str] = {
            table: connection.execute("SELECT sql FROM sqlite_master WHERE name = ?", (table,)).fetchone()[0]
            for table in tables
        }
        self._inserts = [_insert_sql(connection, table) for table in tables]
        self._paths = [scratch.with_name(f"{scratch.name}.{number}.tmp") for number in range(workers)]
        self._rows: queue.Queue[Sequence[tuple[object, ...]] | None] = queue.Queue(maxsize=workers)
        self._errors: list[Exception] = []
        self._threads = [
            threading.Thread(target=self._index, args=(path,), name=f"rapidtriage-fts-{path.name}", daemon=True)
            for path in self._paths
        ]

    def __enter__(self) -> ParallelTextIndex:
        self._remove_files()
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop_workers()
        self._remove_files()

    def add(self, rows: Sequence[tuple[object, ...]]) -> None:
        """Queue ``rows`` for one worker; they must not change afterwards."""
        self._rows.put(rows)

    def finish(self) -> None:
        self._stop_workers()
        if self._errors:
            raise self._errors[0]
        for table in self._schemas:
            try:
                self._copy_index(table)
            except FtsFormatError:
                # WHY: the rows are already in the content table, and FTS5 documents 'rebuild' for that format.
                self._connection.execute(f"INSERT INTO {table}({table}) VALUES('rebuild')")

    def _stop_workers(self) -> None:
        running = [thread for thread in self._threads if thread.is_alive()]
        for _thread in running:
            self._rows.put(None)
        for thread in running:
            thread.join()

    def _remove_files(self) -> None:
        for path in self._paths:
            path.unlink(missing_ok=True)

    def _index(self, path: Path) -> None:
        """Thread body. After a failure it still takes rows, so :meth:`add` never waits for a dead worker."""
        # WHY: each worker of the evidence index gets one sentinel; its iterator stays exhausted if finalizing the index fails.
        batches = iter(self._rows.get, None)
        try:
            self._index_rows(path, batches)
        except Exception as exc:
            self._errors.append(exc)
            for _ in batches:
                pass

    def _index_rows(self, path: Path, batches: Iterator[Sequence[tuple[object, ...]]]) -> None:
        connection = sqlite3.connect(path, isolation_level=None)
        try:
            connection.execute("PRAGMA journal_mode = OFF")
            connection.execute("PRAGMA synchronous = OFF")
            connection.execute(f"PRAGMA cache_size = -{WORKER_CACHE_KIB}")
            connection.execute("BEGIN")
            for table, schema in self._schemas.items():
                connection.execute(schema)
                connection.execute(f"INSERT INTO {table}({table}, rank) VALUES('automerge', 0)")
            for rows in batches:
                for insert in self._inserts:
                    connection.executemany(insert, rows)
            for table in self._schemas:
                connection.execute(f"INSERT INTO {table}({table}) VALUES('optimize')")
            connection.execute("COMMIT")
        finally:
            connection.close()

    def _copy_index(self, table: str) -> None:
        parts: list[tuple[sqlite3.Connection, _Segment]] = []
        opened: list[sqlite3.Connection] = []
        totals: list[int] = []
        try:
            for path in self._paths:
                worker = sqlite3.connect(path)
                opened.append(worker)
                segment = _only_segment(worker, table)
                if segment is None:
                    continue
                parts.append((worker, segment))
                counts = _varints(_block(worker, table, AVERAGES_ROWID))
                totals = [a + b for a, b in zip(totals, counts, strict=True)] if totals else counts
            if parts:
                self._copy_segments(table, parts, totals)
        finally:
            for worker in opened:
                worker.close()

    def _copy_segments(self, table: str, parts: Sequence[tuple[sqlite3.Connection, _Segment]], totals: list[int]) -> None:
        for number, (worker, segment) in enumerate(parts, start=1):
            moved = (number - segment.segment_id) << SEGMENT_SHIFT
            self._copy(
                worker.execute(f"SELECT id + ?, block FROM {table}_data WHERE id > ?", (moved, STRUCTURE_ROWID)),
                f"INSERT INTO {table}_data(id, block) VALUES (?, ?)",
            )
            self._copy(
                worker.execute(f"SELECT ?, term, pgno FROM {table}_idx", (number,)),
                f"INSERT INTO {table}_idx(segid, term, pgno) VALUES (?, ?, ?)",
            )
            self._copy(
                worker.execute(f"SELECT id, sz FROM {table}_docsize"),
                f"INSERT INTO {table}_docsize(id, sz) VALUES (?, ?)",
            )
        cookie = _block(self._connection, table, STRUCTURE_ROWID)[:COOKIE_BYTES]
        # WHY: fts5_index.c structure record format: levels, segments, write counter; per level: merging, segments.
        structure = [1, len(parts), 0, 0, len(parts)]
        for number, (_worker, segment) in enumerate(parts, start=1):
            structure += [number, segment.first_page, segment.last_page]
        for rowid, block in (
            (AVERAGES_ROWID, b"".join(map(_varint, totals))),
            (STRUCTURE_ROWID, cookie + b"".join(map(_varint, structure))),
        ):
            self._connection.execute(f"REPLACE INTO {table}_data(id, block) VALUES (?, ?)", (rowid, block))

    def _copy(self, rows: sqlite3.Cursor, insert: str) -> None:
        while batch := rows.fetchmany(COPY_ROWS):
            self._connection.executemany(insert, batch)


def _insert_sql(connection: sqlite3.Connection, table: str) -> str:
    columns = [str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")]
    return f"INSERT INTO {table}(rowid, {', '.join(columns)}) VALUES (?{', ?' * len(columns)})"


def _only_segment(connection: sqlite3.Connection, table: str) -> _Segment | None:
    """The single segment of an optimized index (``None``: no rows)."""
    version = connection.execute(f"SELECT v FROM {table}_config WHERE k = 'version'").fetchone()
    if version is None or version[0] != FTS5_FORMAT_VERSION:
        raise FtsFormatError(f"{table}: FTS5 format {version}")
    levels, segments, _write_counter, *rest = _varints(_block(connection, table, STRUCTURE_ROWID)[COOKIE_BYTES:])
    if segments == 0:
        return None
    found: list[_Segment] = []
    for _level in range(levels):
        merging, count, *rest = rest
        if merging:
            raise FtsFormatError(f"{table}: unfinished merge")
        for _segment in range(count):
            found.append(_Segment(*rest[:3]))
            rest = rest[3:]
    if segments != 1 or len(found) != 1 or rest:
        raise FtsFormatError(f"{table}: {segments} segments, {len(rest)} unread values")
    return found[0]


def _block(connection: sqlite3.Connection, table: str, rowid: int) -> bytes:
    return connection.execute(f"SELECT block FROM {table}_data WHERE id = ?", (rowid,)).fetchone()[0]


def _varint(value: int) -> bytes:
    """SQLite varint of a value below 2**56: big-endian groups of 7 bits, all but the last marked."""
    groups = [value & 0x7F]
    while value := value >> 7:
        groups.append(value & 0x7F | 0x80)
    return bytes(reversed(groups))


def _varints(data: bytes) -> list[int]:
    values: list[int] = []
    value = 0
    for byte in data:
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            values.append(value)
            value = 0
    return values
