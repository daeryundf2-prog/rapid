"""SQLite table lookup, inventory and folder chains of sync databases."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence

from .constants import (
    MAX_CHAIN_CACHE,
    MAX_CHAIN_STEPS,
    MAX_PATH_DEPTH,
    MAX_SQLITE_TABLES_LISTED,
)


def find_column(columns: Sequence[str], *candidates: str) -> str | None:
    lowered = {column.lower(): column for column in columns}
    for candidate in candidates:
        found = lowered.get(candidate.lower())
        if found is not None:
            return found
    squashed = {column.lower().replace("_", ""): column for column in columns}
    for candidate in candidates:
        found = squashed.get(candidate.lower().replace("_", ""))
        if found is not None:
            return found
    return None


def quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def sqlite_tables(connection: sqlite3.Connection) -> dict[str, list[str]]:
    tables: dict[str, list[str]] = {}
    names = [
        str(row[0])
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    ]
    for table in names[:200]:
        try:
            columns = [str(row[1]) for row in connection.execute(f"PRAGMA table_info({quote_identifier(table)})").fetchall()]
        except sqlite3.Error:
            columns = []
        tables[table] = columns
    return tables


def find_table(tables: Mapping[str, Sequence[str]], *terms: str, exact: Sequence[str] = ()) -> str | None:
    lowered = {name.lower(): name for name in tables}
    for name in exact:
        if name.lower() in lowered:
            return lowered[name.lower()]
    for term in terms:
        for low, name in lowered.items():
            if term in low:
                return name
    return None


def table_inventory(connection: sqlite3.Connection, tables: Mapping[str, Sequence[str]]) -> list[dict[str, object]]:
    listed: list[dict[str, object]] = []
    for name, columns in list(tables.items())[:MAX_SQLITE_TABLES_LISTED]:
        try:
            count = connection.execute(f"SELECT COUNT(*) FROM {quote_identifier(name)}").fetchone()[0]
        except sqlite3.Error:
            count = None
        listed.append({"table": name, "row_count": count, "columns": list(columns)[:40]})
    return listed


ChainCache = dict  # folder id -> (segments top-down, top id, parent links walked); complete chains only


def chain_from_parent(
    parent: object,
    parents: Mapping[object, object],
    names: Mapping[object, str],
    cache: ChainCache | None = None,
) -> tuple[list[str], object, bool]:
    """Folder names from the top down to ``parent`` (inclusive), the first id above the known folders, and a cycle/depth cut flag.

    At most ``MAX_CHAIN_STEPS`` parent links are walked whatever the names (an empty-named chain
    of 200,000 folders is cut, not walked) and at most ``MAX_PATH_DEPTH`` names are kept. With a
    ``cache`` (one per database) every resolved uncut prefix is memoised, so the chains of N
    files cost O(N) walks in total instead of O(N * depth).
    """
    walked: list[object] = []
    seen: set[object] = set()
    current = parent
    cut = False
    base: tuple[tuple[str, ...], object, int] | None = None
    while current is not None and current in names:
        if cache is not None:
            cached = cache.get(current)
            if cached is not None and len(walked) + cached[2] <= MAX_CHAIN_STEPS:
                base = cached
                break
        if current in seen or len(walked) >= MAX_CHAIN_STEPS:
            cut = True
            break
        seen.add(current)
        walked.append(current)
        following = parents.get(current)
        if following is None:
            break
        current = following
    prefix: tuple[str, ...] = base[0] if base is not None else ()
    top = base[1] if base is not None else current
    steps = base[2] if base is not None else 0
    own = [names[item] for item in reversed(walked) if names[item]]
    segments = [*prefix, *own]
    if len(segments) > MAX_PATH_DEPTH:
        segments = segments[-MAX_PATH_DEPTH:]
        cut = True
    if cache is not None and not cut and len(cache) < MAX_CHAIN_CACHE:
        # Memoise every walked node top-down: node k's chain is the prefix plus the names above it.
        running = list(prefix)
        for depth, item in enumerate(reversed(walked), start=1):
            if names[item]:
                running.append(names[item])
            if len(cache) >= MAX_CHAIN_CACHE:
                break
            cache.setdefault(item, (tuple(running), top, steps + depth))
    return segments, top, cut
