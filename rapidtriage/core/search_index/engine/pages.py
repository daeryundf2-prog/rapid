"""Cursors and keyset pages."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from collections.abc import Iterable, Iterator

from ...evidence_text import json_text
from ..query import QueryError
from .budget import Budget
from .compiler import Driver, SearchOptions

CURSOR_VERSION = 3
SQL_INT_MAX = 2**63 - 1
TS_NULL_HIGH = 253_402_300_800_000
TS_NULL_LOW = -62_135_596_800_001
DRIVER_CHUNK = 2000
DRIVER_MAX_CHUNKS = 10
STREAM_FETCH = 512
SORTS = ("relevance", "ts", "-ts", "path")


# ---------------------------------------------------------------------------
# cursors
# ---------------------------------------------------------------------------


def query_hash(q: str, options: SearchOptions, collapse: bool, build_id: str) -> str:
    payload = json_text({"q": q.strip(), "options": options.cache_key(), "collapse": collapse, "build": build_id}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8", "backslashreplace")).hexdigest()[:16]


def encode_cursor(qhash: str, sort: str, effective: str, key: object, row_id: int, direction: str) -> str:
    payload = json_text(
        {"v": CURSOR_VERSION, "qhash": qhash, "sort": sort, "es": effective, "last": [key, row_id], "dir": direction},
        separators=(",", ":"),
    )
    return base64.urlsafe_b64encode(payload.encode("utf-8", "backslashreplace")).decode("ascii").rstrip("=")


def _sql_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and -SQL_INT_MAX - 1 <= value <= SQL_INT_MAX


def decode_cursor(cursor: str, qhash: str, sort: str) -> tuple[object, int, str, str]:
    """``(key, row_id, direction, effective sort)``; 400 for anything that is not this query's cursor."""
    message = "커서가 이 질의에 맞지 않습니다"
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise QueryError(message) from exc
    if not isinstance(payload, dict) or payload.get("v") != CURSOR_VERSION or payload.get("qhash") != qhash or payload.get("sort") != sort:
        raise QueryError(message)
    effective = payload.get("es")
    last = payload.get("last")
    direction = payload.get("dir") or "next"
    if effective not in SORTS or not isinstance(last, list) or len(last) != 2 or direction not in {"next", "prev"}:
        raise QueryError(message)
    key, row_id = last
    if not _sql_int(row_id) or row_id < 0:
        raise QueryError(message)
    if not (_sql_int(key) or (isinstance(key, str) and len(key) <= 4096)):
        raise QueryError(message)
    return key, row_id, direction, str(effective)


# ---------------------------------------------------------------------------
# pages
# ---------------------------------------------------------------------------


def _key_sql(sort: str, collapse: bool) -> tuple[str, str]:
    """(key expression, ORDER direction)."""
    if sort == "ts":
        key = f"COALESCE(ts, {TS_NULL_HIGH})"
        return (f"MIN({key})" if collapse else key), "ASC"
    if sort == "-ts":
        key = f"COALESCE(ts, {TS_NULL_LOW})"
        return (f"MAX({key})" if collapse else key), "DESC"
    if sort == "path":
        return ("MIN(path_fold)" if collapse else "path_fold"), "ASC"
    return ("MIN(doc_id)" if collapse else "doc_id"), "ASC"


def page_ids(
    connection: sqlite3.Connection,
    source: str,
    source_params: list[object],
    *,
    sort: str,
    collapse: bool,
    limit: int,
    after: tuple[object, int] | None,
    direction: str,
) -> list[tuple[int, int, object]]:
    """Keyset page over ``source`` -> ``[(row_id, representative doc_id, key)]`` in display order."""
    key, order = _key_sql(sort, collapse)
    forward = direction == "next"
    effective = order if forward else ("DESC" if order == "ASC" else "ASC")
    comparator = ">" if effective == "ASC" else "<"
    rid = "group_id" if collapse else "doc_id"
    params = list(source_params)
    keyset = ""
    if after is not None:
        keyset = f"({key}, {rid}) {comparator} (?, ?)"
        params.extend([after[0], after[1]])
    if collapse:
        # WHY: IndexWriter assigns ids in timestamp order, followed by clocks of unknown zone; the latest matching instant
        # is shown when it is the sort key.
        representative = "COALESCE(MAX(CASE WHEN ts IS NOT NULL THEN doc_id END), MIN(doc_id))" if sort == "-ts" else "MIN(doc_id)"
        sql = (
            f"SELECT group_id AS rid, {representative} AS rep, {key} AS k FROM {source} GROUP BY group_id "
            + (f"HAVING {keyset} " if keyset else "")
            + f"ORDER BY k {effective}, rid {effective} LIMIT ?"
        )
    else:
        sql = (
            f"SELECT doc_id AS rid, doc_id AS rep, {key} AS k FROM {source} "
            + (f"WHERE {keyset} " if keyset else "")
            + f"ORDER BY k {effective}, rid {effective} LIMIT ?"
        )
    params.append(limit)
    rows = [(int(row[0]), int(row[1]), row[2]) for row in connection.execute(sql, params)]
    return rows if forward else list(reversed(rows))


def _collect_groups(rows: Iterable[tuple[int, int]], *, collapse: bool, want: int) -> tuple[list[tuple[int, int, object]], bool]:
    """``(doc_id, group_id)`` rows in scan order -> page entries ``(rid, rep, key)`` (``want`` at most) and whether more exist."""
    entries: list[tuple[int, int, object]] = []
    if not collapse:
        for doc_id, _group_id in rows:
            if len(entries) == want:
                return entries, True
            entries.append((doc_id, doc_id, doc_id))
        return entries, False
    current: int | None = None
    rep = 0
    for doc_id, group_id in rows:
        if group_id != current:
            if current is not None:
                entries.append((current, rep, rep))
                if len(entries) == want:
                    return entries, True
            current, rep = group_id, doc_id
        else:
            rep = min(rep, doc_id)
    if current is not None:
        entries.append((current, rep, rep))
    return entries[:want], len(entries) > want


def stream_page(
    connection: sqlite3.Connection,
    where: str,
    params: list[object],
    *,
    collapse: bool,
    limit: int,
    after: int | None,
    direction: str,
    budget: Budget,
) -> tuple[list[tuple[int, int, object]], bool]:
    """Relevance page streaming the set-mode predicate in ``doc_id`` order (stops at ``limit + 1``)."""
    forward = direction == "next"
    order = "ASC" if forward else "DESC"
    column = "d.group_id" if collapse else "d.doc_id"
    sql = f"SELECT d.doc_id, d.group_id FROM search_doc d WHERE ({where})"
    sql_params = list(params)
    if after is not None:
        sql += f" AND {column} {'>' if forward else '<'} ?"
        sql_params.append(after)
    sql += f" ORDER BY d.doc_id {order}"
    cursor = connection.execute(sql, sql_params)

    def rows() -> Iterator[tuple[int, int]]:
        while True:
            chunk = cursor.fetchmany(STREAM_FETCH)
            if not chunk:
                return
            for doc_id, group_id in chunk:
                yield int(doc_id), int(group_id)
            budget.check()

    try:
        entries, more = _collect_groups(rows(), collapse=collapse, want=limit)
    finally:
        cursor.close()
    return (entries if forward else list(reversed(entries))), more


def driver_page(
    connection: sqlite3.Connection,
    driver: Driver,
    row_where: str,
    row_params: list[object],
    *,
    collapse: bool,
    limit: int,
    after: int | None,
    direction: str,
    budget: Budget,
) -> tuple[list[tuple[int, int, object]], bool] | None:
    """Relevance page in the FTS index's own order (``rowid > :after LIMIT n``), each chunk checked in row mode.

    ``None`` when ``DRIVER_MAX_CHUNKS`` chunks did not fill the page (a dense keyword with a
    selective rest): the caller falls back to the set-mode plan.
    """
    forward = direction == "next"
    pattern = f"%{driver.literal}%"
    after_doc: int | None = None
    bound: int | None = None
    if after is not None:
        if collapse:
            bound = after
        else:
            after_doc = after
            row = connection.execute("SELECT group_id FROM search_doc WHERE doc_id = ?", (after,)).fetchone()
            group = int(row[0]) if row is not None else after
            bound = group - 1 if forward else group + 1  # the after-row's own group may still hold rows
    entries: list[tuple[int, int, object]] = []
    for _round in range(DRIVER_MAX_CHUNKS):
        if forward:
            sql = "SELECT rowid FROM search_text WHERE text LIKE ?" + (" AND rowid > ?" if bound is not None else "") + " ORDER BY rowid LIMIT ?"
        else:
            sql = "SELECT rowid FROM search_text WHERE text LIKE ?" + (" AND rowid < ?" if bound is not None else "") + " ORDER BY rowid DESC LIMIT ?"
        ids = [int(row[0]) for row in connection.execute(sql, [pattern, *([bound] if bound is not None else []), DRIVER_CHUNK])]
        if not ids:
            return (entries if forward else list(reversed(entries))), False
        bound = ids[-1]
        marks = ", ".join("?" for _ in ids)
        check = f"SELECT d.doc_id, d.group_id FROM search_doc d WHERE d.group_id IN ({marks}) AND ({row_where})"
        check_params: list[object] = [*ids, *row_params]
        if after_doc is not None:
            check += f" AND d.doc_id {'>' if forward else '<'} ?"
            check_params.append(after_doc)
        check += f" ORDER BY d.doc_id {'ASC' if forward else 'DESC'}"
        found = [(int(row[0]), int(row[1])) for row in connection.execute(check, check_params)]
        chunk_entries, _more = _collect_groups(found, collapse=collapse, want=len(found) + 1)
        for entry in chunk_entries:
            if len(entries) == limit:
                return (entries if forward else list(reversed(entries))), True
            entries.append(entry)
        budget.check()
        if len(ids) < DRIVER_CHUNK:
            return (entries if forward else list(reversed(entries))), False
    return None
