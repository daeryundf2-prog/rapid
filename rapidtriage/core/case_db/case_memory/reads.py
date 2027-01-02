"""Case-memory entries, their history, integrity warnings and search."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping, Sequence

from ..earlier_decisions import ANSWER_TABLE, CONFIRMED
from ..review_conflict import HISTORY_VERSION_SQL, mark_version
from ..review_verdict import verdict_select_sql
from ..schema import has_table
from .drafts import (
    KIND_LABELS,
    TEXT_MAX,
    UNRESOLVED_TARGET,
    CaseMemoryError,
    _clean_text,
)
from .schema import AUDIT_TARGET_TYPE, FTS_TABLE, _fts_tokenizer, memory_tables_present

SEARCH_LIMIT_MAX = 100
SUBSTRING_QUERY_MAX_CHARS = 2


def current_verdict(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> dict[str, object]:
    """The row's verdict now: ``status`` (``unreviewed`` without a mark), version token, who set it and when."""
    if target_type == UNRESOLVED_TARGET or not target_id:
        return {"status": "", "version": 0, "by": "", "at": ""}
    row = connection.execute(
        f"SELECT status, {verdict_select_sql(connection)} FROM review_mark "
        "WHERE case_id = ? AND target_type = ? AND target_id = ? LIMIT 1",
        (case_id, target_type, target_id),
    ).fetchone()
    return {
        "status": str(row[0] or "unreviewed") if row is not None else "unreviewed",
        "version": mark_version(connection, case_id, target_type, target_id),
        "by": str(row[1] or "") if row is not None else "",
        "at": str(row[2] or "") if row is not None else "",
    }


def _entry_row(connection: sqlite3.Connection, case_id: str, citation_id: str) -> sqlite3.Row:
    row = connection.execute(
        "SELECT * FROM case_memory_entry WHERE case_id = ? AND citation_id = ?", (case_id, citation_id)
    ).fetchone()
    if row is None:
        raise CaseMemoryError(f"메모 항목을 찾을 수 없습니다: {citation_id}", status=404)
    return row


def _entry_payload(row: sqlite3.Row, sources: list[dict[str, object]]) -> dict[str, object]:
    return {
        "citation_id": str(row["citation_id"]),
        "kind": str(row["kind"]),
        "kind_label": KIND_LABELS[str(row["kind"])],
        "claim_level": str(row["claim_level"]),
        "text": str(row["text"]),
        "state": str(row["state"]),
        "supersedes_id": row["supersedes_id"],
        "valid_from": str(row["valid_from"] or ""),
        "valid_to": str(row["valid_to"] or ""),
        "author": str(row["author"]),
        "author_kind": str(row["author_kind"]),
        "session_ref": str(row["session_ref"] or ""),
        "created_at": str(row["created_at"]),
        "closed_at": str(row["closed_at"] or ""),
        "closed_by": str(row["closed_by"] or ""),
        "close_reason": str(row["close_reason"] or ""),
        "source_count": len(sources),
        "sources": sources,
    }


def _sources_by_entry(connection: sqlite3.Connection, entry_ids: Sequence[int]) -> dict[int, list[dict[str, object]]]:
    grouped: dict[int, list[dict[str, object]]] = {entry_id: [] for entry_id in entry_ids}
    for start in range(0, len(entry_ids), 500):
        chunk = list(entry_ids[start : start + 500])
        if not chunk:
            continue
        for row in connection.execute(
            f"SELECT * FROM case_memory_source WHERE entry_id IN ({', '.join('?' for _ in chunk)}) ORDER BY entry_id, ordinal",
            chunk,
        ):
            grouped[int(row["entry_id"])].append(
                {
                    "ordinal": int(row["ordinal"]),
                    "collection": str(row["collection"]),
                    "kind": str(row["kind"] or ""),
                    "locator": str(row["locator"]),
                    "target_type": str(row["target_type"]),
                    "target_id": str(row["target_id"]),
                    "row_sha256": str(row["row_sha256"]),
                    "event_type": str(row["event_type"] or ""),
                    "row_time": str(row["row_time"] or ""),
                    "verdict_status": str(row["verdict_status"] or ""),
                    "verdict_version": int(row["verdict_version"] or 0),
                }
            )
    return grouped


def _with_row_factory(connection: sqlite3.Connection) -> sqlite3.Connection:
    connection.row_factory = sqlite3.Row
    return connection


def _entries(
    connection: sqlite3.Connection, case_id: str, where: str = "", params: Sequence[object] = (), *, limit: int = -1
) -> list[dict[str, object]]:
    rows = connection.execute(
        f"SELECT * FROM case_memory_entry WHERE case_id = ?{where} ORDER BY id DESC LIMIT ?", (case_id, *params, limit)
    ).fetchall()
    sources = _sources_by_entry(connection, [int(row["id"]) for row in rows])
    return [_entry_payload(row, sources[int(row["id"])]) for row in rows]


def list_entries(connection: sqlite3.Connection, case_id: str, *, states: Sequence[str] = (), kinds: Sequence[str] = ()) -> list[dict[str, object]]:
    """Every entry of the case (newest first) in ``states`` / ``kinds`` (empty: all); none without the tables."""
    _with_row_factory(connection)
    if not memory_tables_present(connection):
        return []
    where = ""
    params: list[object] = []
    for column, values in (("state", states), ("kind", kinds)):
        if values:
            where += f" AND {column} IN ({', '.join('?' for _ in values)})"
            params.extend(values)
    return _entries(connection, case_id, where, params)


def entry_events(connection: sqlite3.Connection, case_id: str, entry_id: int) -> list[dict[str, object]]:
    return [
        {
            "action": str(row["action"]),
            "actor": str(row["actor"]),
            "at": str(row["at"]),
            "reason": str(row["reason"] or ""),
            "payload": json.loads(str(row["payload_json"] or "{}")),
        }
        for row in connection.execute(
            "SELECT * FROM case_memory_event WHERE case_id = ? AND entry_id = ? ORDER BY id", (case_id, entry_id)
        )
    ]


def get_entry(connection: sqlite3.Connection, case_id: str, citation_id: str) -> dict[str, object]:
    """One entry with its sources, its history and each cited row's verdict now."""
    _with_row_factory(connection)
    if not memory_tables_present(connection):
        raise CaseMemoryError(f"메모 항목을 찾을 수 없습니다: {citation_id}", status=404)
    row = _entry_row(connection, case_id, citation_id)
    entry_id = int(row["id"])
    sources = _sources_by_entry(connection, [entry_id])[entry_id]
    verdicts = _cited_verdicts(connection, case_id, entry_id=entry_id) if sources else {}
    for source in sources:
        verdict = verdicts[str(source["target_type"]), str(source["target_id"])]
        source["verdict_now"] = verdict
        source["verdict_changed"] = _verdict_changed(source, verdict)
    payload = _entry_payload(row, sources)
    payload["events"] = entry_events(connection, case_id, int(row["id"]))
    supersedes = row["supersedes_id"]
    if supersedes is not None:
        previous = connection.execute("SELECT citation_id FROM case_memory_entry WHERE id = ?", (supersedes,)).fetchone()
        payload["supersedes"] = str(previous[0]) if previous is not None else ""
    later = connection.execute(
        "SELECT citation_id FROM case_memory_entry WHERE supersedes_id = ? ORDER BY id", (int(row["id"]),)
    ).fetchone()
    payload["superseded_by"] = str(later[0]) if later is not None else ""
    return payload


_EVENT_STATES = {"created": "active", "superseded": "superseded", "withdrawn": "withdrawn", "done": "done", "reopened": "active"}
_AUDITED_ENTRY_FIELDS = ("kind", "claim_level", "text", "valid_from", "valid_to", "author_kind", "session_ref")
_AUDITED_SOURCE_FIELDS = (
    "collection", "kind", "locator", "target_type", "target_id", "row_sha256", "event_type", "row_time",
    "verdict_status", "verdict_version",
)


def integrity_warnings(connection: sqlite3.Connection, case_id: str, citation_id: str = "") -> list[dict[str, object]]:
    """Notes the case DB file was changed under, outside this module: ``{citation_id, type}``.

    The triggers hold on every API path, but a direct write to the file can drop them first. Each
    note is checked against what it was written with: ``audit-mismatch`` when its text, author,
    kind, claim level, creation time, claimed time range, session, superseded note or cited rows
    differ from its ``memory.created`` audit row (or it has none), ``state-unrecorded`` when its
    state is not the one its events lead to, ``entry-missing`` when an audit row names a note the
    table no longer holds. An edit that rewrites the audit row to match is not seen here.
    ``citation_id`` checks that one note only.
    """
    _with_row_factory(connection)
    if not memory_tables_present(connection):
        return []
    one = " AND target_id = ?" if citation_id else ""
    audited: dict[str, list[dict[str, object]]] = {}
    for row in connection.execute(
        "SELECT target_id, actor, timestamp, params_json FROM audit_event WHERE case_id = ? AND action = 'memory.created' "
        f"AND target_type = ?{one} ORDER BY id",
        (case_id, AUDIT_TARGET_TYPE, *([citation_id] if citation_id else [])),
    ):
        try:
            params = json.loads(str(row["params_json"] or "{}"))
        except ValueError:
            params = {}
        audited.setdefault(str(row["target_id"]), []).append(
            {**(params if isinstance(params, dict) else {}), "author": str(row["actor"]), "created_at": str(row["timestamp"])}
        )
    rows = connection.execute(
        "SELECT e.*, p.citation_id AS supersedes_citation FROM case_memory_entry e "
        "LEFT JOIN case_memory_entry p ON p.id = e.supersedes_id "
        f"WHERE e.case_id = ?{' AND e.citation_id = ?' if citation_id else ''} ORDER BY e.id",
        (case_id, *([citation_id] if citation_id else [])),
    ).fetchall()
    entry_ids = [int(row["id"]) for row in rows]
    states: dict[int, str] = {}
    for start in range(0, len(entry_ids), 500):
        chunk = entry_ids[start : start + 500]
        for row in connection.execute(
            f"SELECT entry_id, action FROM case_memory_event WHERE entry_id IN ({', '.join('?' for _ in chunk)}) ORDER BY id",
            chunk,
        ):
            if (state := _EVENT_STATES.get(str(row["action"]))) is not None:
                states[int(row["entry_id"])] = state
    sources = _sources_by_entry(connection, entry_ids)
    warnings: list[dict[str, object]] = []
    for row in rows:
        cited = str(row["citation_id"])
        records = audited.pop(cited, [])
        if len(records) != 1 or not _matches_audit(row, sources[int(row["id"])], records[0]):
            warnings.append({"citation_id": cited, "type": "audit-mismatch"})
        if states.get(int(row["id"])) != str(row["state"]):
            warnings.append({"citation_id": cited, "type": "state-unrecorded"})
    warnings.extend({"citation_id": cited, "type": "entry-missing"} for cited in audited)
    return warnings


def _matches_audit(row: sqlite3.Row, sources: Sequence[Mapping[str, object]], audit: Mapping[str, object]) -> bool:
    text = str(audit.get("text") or "")
    if audit.get("text_sha256") != hashlib.sha256(text.encode("utf-8")).hexdigest():
        return False
    if (audit["author"], audit["created_at"], str(audit.get("supersedes") or "")) != (
        str(row["author"]), str(row["created_at"]), str(row["supersedes_citation"] or "")
    ):
        return False
    if any(str(audit.get(name) or "") != str(row[name] or "") for name in _AUDITED_ENTRY_FIELDS):
        return False
    cited = audit.get("sources")
    if not isinstance(cited, list) or len(cited) != len(sources):
        return False
    return all(
        isinstance(written, Mapping) and all(written.get(name) == stored[name] for name in _AUDITED_SOURCE_FIELDS)
        for written, stored in zip(cited, sources, strict=True)
    )


def _verdict_changed(source: Mapping[str, object], verdict: Mapping[str, object]) -> bool:
    """True when the cited row's verdict status is not the one it had when the note was written."""
    if source.get("target_type") == UNRESOLVED_TARGET:
        return False
    return str(source.get("verdict_status") or "unreviewed") != str(verdict.get("status") or "unreviewed")


def search_entries(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    query: str = "",
    kinds: Sequence[str] = (),
    states: Sequence[str] = ("active",),
    limit: int = 20,
) -> tuple[list[dict[str, object]], str]:
    """``(entries newest first, search mode)``; mode is ``trigram``, ``unicode61``, ``substring`` or ``list``."""
    _with_row_factory(connection)
    if not memory_tables_present(connection):
        return [], "list"
    where = ""
    params: list[object] = []
    if kinds:
        where += f" AND kind IN ({', '.join('?' for _ in kinds)})"
        params.extend(kinds)
    if states:
        where += f" AND state IN ({', '.join('?' for _ in states)})"
        params.extend(states)
    text = _clean_text(query, label="검색어(q)", limit=TEXT_MAX)
    mode = "list"
    if text:
        if len(text) <= SUBSTRING_QUERY_MAX_CHARS:
            # WHY: trigram cannot match 1-2 characters and unicode61 misses them inside words
            # (the document search rule, case_db/search/documents.py), so the byte-exact note text is scanned.
            mode = "substring"
            where += " AND instr(lower(text), lower(?)) > 0"
            params.append(text)
        else:
            mode = _fts_tokenizer(connection)
            where += f" AND id IN (SELECT rowid FROM {FTS_TABLE} WHERE {FTS_TABLE} MATCH ?)"
            params.append('"' + text.replace('"', '""') + '"')
    return _entries(connection, case_id, where, params, limit=max(1, min(int(limit), SEARCH_LIMIT_MAX))), mode


def memory_refs_for_target(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> dict[int, list[str]]:
    """``{verdict version: [memory citation ids]}`` of the notes citing this row at that version."""
    if not memory_tables_present(connection):
        return {}
    refs: dict[int, list[str]] = {}
    for row in connection.execute(
        "SELECT s.verdict_version, e.citation_id FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id "
        # WHY: a carried note cites a version of the original database's history. A matching
        # version number in this database refers to a different write, not the same row identity.
        "WHERE e.case_id = ? AND s.target_type = ? AND s.target_id = ? AND e.id NOT IN ("
        "SELECT ev.entry_id FROM case_memory_event ev WHERE ev.case_id = ? AND ev.action = 'created' "
        "AND json_type(ev.payload_json, '$.carried_from.replay_verdict_versions') = 'array') ORDER BY e.id",
        (case_id, target_type, target_id, case_id),
    ):
        citations = refs.setdefault(int(row[0] or 0), [])
        if str(row[1]) not in citations:
            citations.append(str(row[1]))
    return refs


_Verdicts = Mapping[tuple[str, str], Mapping[str, object]]


def _cited_rows_sql(connection: sqlite3.Connection) -> str:
    """The immutable citation and the row whose verdict the examiner confirmed it for."""
    columns, join = "s.target_id AS current_id, '' AS confirmed_at", ""
    if has_table(connection, ANSWER_TABLE):
        columns = "COALESCE(a.row_id, s.target_id) AS current_id, a.answered_at AS confirmed_at"
        join = (
            f" LEFT JOIN {ANSWER_TABLE} a ON a.case_id = e.case_id AND a.answer = '{CONFIRMED}' "
            "AND a.target_type = s.target_type AND a.target_id = s.target_id"
        )
    return (
        "SELECT s.entry_id, s.ordinal, s.target_type, s.target_id, s.verdict_status, s.verdict_version, "
        f"s.collection, s.kind, s.locator, e.case_id, e.state, {columns} FROM case_memory_source s "
        f"JOIN case_memory_entry e ON e.id = s.entry_id{join} WHERE e.case_id = ?"
    )


def _cited_verdicts(connection: sqlite3.Connection, case_id: str, *, entry_id: int | None = None) -> _Verdicts:
    """Current verdicts for one note, or for all active notes in a brief."""
    scope = "state = 'active'" if entry_id is None else "entry_id = ?"
    rows = connection.execute(
        "SELECT cited.target_type, cited.target_id, review_mark.status, "
        f"{verdict_select_sql(connection)}, {HISTORY_VERSION_SQL} AS version "
        "FROM (SELECT DISTINCT target_type, target_id, current_id "
        f"FROM ({_cited_rows_sql(connection)}) WHERE {scope}) cited "
        "LEFT JOIN review_mark ON review_mark.case_id = ? AND review_mark.target_type = cited.target_type "
        "AND review_mark.target_id = cited.current_id",
        (case_id, case_id) if entry_id is None else (case_id, entry_id, case_id),
    )
    return {
        (row["target_type"], row["target_id"]): {
            "status": str(row["status"] or "unreviewed"), "version": int(row["version"] or 0),
            "by": str(row["status_by"] or ""), "at": str(row["status_at"] or ""),
        } if row["target_type"] != UNRESOLVED_TARGET and row["target_id"] else {
            "status": "", "version": 0, "by": "", "at": "",
        }
        for row in rows
    }


def stale_sources(entries: Sequence[Mapping[str, object]], verdicts: _Verdicts) -> list[dict[str, object]]:
    """Cited rows of ``entries`` whose verdict changed since the note: ``{citation_id, locator, was, now, by, at}``."""
    stale: list[dict[str, object]] = []
    for entry in entries:
        for source in entry.get("sources") or []:  # type: ignore[union-attr]
            target = str(source["target_type"]), str(source["target_id"])
            verdict = verdicts[target]
            if _verdict_changed(source, verdict):
                stale.append(
                    {
                        "citation_id": entry["citation_id"],
                        "collection": source["collection"],
                        "kind": source["kind"],
                        "locator": source["locator"],
                        "was": str(source["verdict_status"] or "unreviewed"),
                        "now": verdict["status"],
                        "by": verdict["by"],
                        "at": verdict["at"],
                        "version": verdict["version"],
                    }
                )
    return stale
