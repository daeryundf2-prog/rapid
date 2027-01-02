"""Timeline events kept on disk while the stage merges, orders and writes them."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from pathlib import Path

from .times import event_sort_key

RECENT_EVENTS = 2_000
"""Newest events held decoded: later rows of the same record mostly merge into one of them."""
READ_ROWS = 1_000
CACHE_KIB = 64 * 1024

encode_event = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), default=str).encode
"""The event text of ``timeline.json``."""

_INSERT_EVENT = "INSERT INTO event VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body"


class EventSpool:
    """The events of one timeline in a private SQLite file (``None``: in memory), read in time order.

    ``body`` is the event's final JSON text, so writing ``timeline.json`` copies it.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path: Path | None = None
        with ExitStack() as startup:
            if path is not None:
                # Keep the random name within the old run path length and the case export's temporary-file pattern.
                with tempfile.NamedTemporaryFile(dir=path.parent, prefix="rapidtriage-", suffix=".tmp.sqlite3", delete=False) as file:
                    self.path = Path(file.name)
                startup.callback(self.path.unlink, missing_ok=True)
            self._connection = sqlite3.connect(self.path or ":memory:", isolation_level=None)
            startup.callback(self._connection.close)
            self._create_tables()
            self._resources = startup.pop_all()
        self._count = 0
        self._reads: list[sqlite3.Cursor] = []
        self._recent: OrderedDict[bytes, tuple[int, dict[str, object]]] = OrderedDict()

    def _create_tables(self) -> None:
        self._connection.executescript(
            f"""
            PRAGMA journal_mode = OFF;
            PRAGMA synchronous = OFF;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -{CACHE_KIB};
            CREATE TABLE event (
                id INTEGER PRIMARY KEY, time_group INTEGER, ticks INTEGER,
                timestamp BLOB, source BLOB, path BLOB, body BLOB
            );
            CREATE INDEX event_order ON event (time_group, ticks, timestamp, source, path, id);
            CREATE TABLE record_key (key BLOB PRIMARY KEY, id INTEGER) WITHOUT ROWID;
            BEGIN;
            """
        )

    def __enter__(self) -> EventSpool:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        # WHY: provenance: a reader that an error stopped keeps the file open, and on Windows the failed removal would hide that error.
        for cursor in self._reads:
            cursor.close()
        self._resources.close()

    def append(self, event: dict[str, object], key: bytes | None = None) -> None:
        """Add ``event``; with a ``key``, :meth:`find` returns it for later changes."""
        event_id = self._count
        self._count += 1
        if key is None:
            self._store(event_id, event)
        else:
            self._keep(key, event_id, event)

    def find(self, key: bytes) -> dict[str, object] | None:
        """The event of ``key``. Changes made to it before the next call are kept."""
        found = self._recent.get(key)
        if found is not None:
            self._recent.move_to_end(key)
            return found[1]
        row = self._connection.execute(
            "SELECT id, body FROM event WHERE id = (SELECT id FROM record_key WHERE key = ?)", (key,)
        ).fetchone()
        if row is None:
            return None
        event = json.loads(_text(row[1]))
        self._keep(key, row[0], event)
        return event

    def in_added_order(self) -> list[dict[str, object]]:
        self._flush()
        return [json.loads(_text(body)) for body, in self._connection.execute("SELECT body FROM event ORDER BY id")]

    def update_each(self, change: Callable[[dict[str, object]], None]) -> None:
        """Apply ``change`` to every event in time order; it must leave the time, source and path alone."""
        for event_id, body in self._ordered():
            event = json.loads(_text(body))
            change(event)
            changed = _blob(encode_event(event))
            if changed != body:
                self._connection.execute("UPDATE event SET body = ? WHERE id = ?", (changed, event_id))

    def encoded(self) -> Iterator[str]:
        for _event_id, body in self._ordered():
            yield _text(body)

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[dict[str, object]]:
        return map(json.loads, self.encoded())

    def _ordered(self) -> Iterator[tuple[int, bytes]]:
        self._flush()
        cursor = self._connection.execute(
            "SELECT id, body FROM event ORDER BY time_group, ticks, timestamp, source, path, id"
        )
        self._reads.append(cursor)
        while rows := cursor.fetchmany(READ_ROWS):
            yield from rows

    def _keep(self, key: bytes, event_id: int, event: dict[str, object]) -> None:
        self._recent[key] = (event_id, event)
        if len(self._recent) > RECENT_EVENTS:
            self._write_recent(*self._recent.popitem(last=False))

    def _flush(self) -> None:
        while self._recent:
            self._write_recent(*self._recent.popitem(last=False))

    def _write_recent(self, key: bytes, entry: tuple[int, dict[str, object]]) -> None:
        self._store(*entry)
        self._connection.execute("INSERT OR IGNORE INTO record_key VALUES (?, ?)", (key, entry[0]))

    def _store(self, event_id: int, event: dict[str, object]) -> None:
        group, ticks, timestamp, source, path = event_sort_key(event)
        self._connection.execute(
            _INSERT_EVENT,
            (event_id, group, ticks, _blob(timestamp), _blob(source), _blob(path), _blob(encode_event(event))),
        )


def _blob(text: str) -> bytes:
    # WHY: evidence text can hold a lone surrogate; UTF-8 bytes also order like Python's code points.
    return text.encode("utf-8", "surrogatepass")


def _text(body: bytes) -> str:
    return body.decode("utf-8", "surrogatepass")
