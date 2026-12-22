"""Citation id allocation from ``citation_sequence``."""

from __future__ import annotations

import sqlite3

from ..base import CaseDatabaseError
from ..constants import CITATION_KIND_PREFIXES, CITATION_WIDTH


class CitationAllocator:
    """Citation ids for a bulk import from one ``citation_sequence`` read.

    ``next_citation_id_for_connection`` costs four statements per row (a
    fifth of a 280k-row import); this reads the sequence and prefix on the
    first id, counts in Python and writes the sequence back on ``flush``
    (before each periodic commit and on exit, before the connection's own
    commit). Ids are identical to per-row allocation.
    """

    def __init__(self, connection: sqlite3.Connection, case_id: str, kind: str) -> None:
        self._connection = connection
        self._case_id = case_id
        self._kind = kind.strip().lower()
        self._stem = ""
        self._last: int | None = None
        self._flushed: int | None = None

    def __enter__(self) -> CitationAllocator:
        return self

    def __exit__(self, exc_type: object, *_exc: object) -> None:
        if exc_type is None:
            self.flush()

    def next(self) -> str:
        if self._last is None:
            first = next_citation_id_for_connection(self._connection, self._case_id, self._kind)
            self._stem, _, number = first.rpartition("-")
            self._last = int(number)
            self._flushed = self._last + 1
        else:
            self._last += 1
        return f"{self._stem}-{self._last:0{CITATION_WIDTH}d}"

    def flush(self) -> None:
        if self._last is None or self._last + 1 == self._flushed:
            return
        self._connection.execute(
            "UPDATE citation_sequence SET next_value = MAX(next_value, ?) WHERE case_id = ? AND kind = ?",
            (self._last + 1, self._case_id, self._kind),
        )
        self._flushed = self._last + 1


def next_citation_id_for_connection(connection: sqlite3.Connection, case_id: str, kind: str) -> str:
    normalized_kind = kind.strip().lower()
    prefix = CITATION_KIND_PREFIXES.get(normalized_kind)
    if prefix is None:
        supported = ", ".join(sorted(CITATION_KIND_PREFIXES))
        raise CaseDatabaseError(f"unsupported citation kind: {kind} (supported: {supported})")
    case = connection.execute(
        "SELECT citation_prefix FROM case_record WHERE case_id = ?",
        (case_id,),
    ).fetchone()
    if case is None:
        raise CaseDatabaseError(f"case not found: {case_id}")
    connection.execute(
        """
        INSERT INTO citation_sequence (case_id, kind, next_value)
        VALUES (?, ?, 1)
        ON CONFLICT(case_id, kind) DO NOTHING
        """,
        (case_id, normalized_kind),
    )
    row = connection.execute(
        "SELECT next_value FROM citation_sequence WHERE case_id = ? AND kind = ?",
        (case_id, normalized_kind),
    ).fetchone()
    value = int(row["next_value"])
    connection.execute(
        "UPDATE citation_sequence SET next_value = ? WHERE case_id = ? AND kind = ?",
        (value + 1, case_id, normalized_kind),
    )
    return f"{case['citation_prefix']}-{prefix}-{value:0{CITATION_WIDTH}d}"
