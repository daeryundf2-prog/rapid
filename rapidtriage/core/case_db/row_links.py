"""Evidence rows that a later import of the same run holds under a new row id.

Review marks, their history, report items and case-memory notes name a case DB row by ``target_type`` +
``target_id``, and history and notes are append-only. When a resumed run imports changed outputs, the rows get
new ids. A link then says which row of the latest import is the evidence row a mark names; the mark stays as it is.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Collection, Hashable, Iterator, Mapping
from functools import lru_cache
from typing import NamedTuple

from ..collection_index import FINGERPRINT_FILE_LIMIT
from ..evidence_text import stored_path
from .helpers import SHARED_DETAILS_KEY, normalize_path_for_db, stable_payload_sha256
from .import_evidence import (
    CHANGED,
    RETIMED,
    SAME,
    UNPROVEN,
    UNPROVEN_TEXT,
    UNREAD,
    UNREAD_REASON,
    ImportEvidence,
    carries_unproven,
    compare_files,
    file_digest,
)
from .review_conflict import ACTIVE_MARK_SQL
from .review_undo import verdict_given_at
from .row_fields import (
    DERIVED_BLOCKS,
    DERIVED_LABELS,
    DERIVED_VALUES,
    RECORD_NAMES,
    RECORD_NUMBERS,
)
from .schema import artifact_data_select_sql, artifact_row_data_json

ROW_LINK_TABLE = "evidence_row_link"
WAITING_TABLE = "evidence_row_waiting"
"""Decisions left on the row of an earlier import because their file was not read; the next run follows them from there."""
_TARGET_TABLES = ("review_mark", "review_mark_history", "report_item", "case_memory_source")
_ROW_TABLES = ("file_record", "indexed_document", "artifact", "event")
_INDICATOR_PARSER = "rapidtriage-indicators"


def _has_table(connection: sqlite3.Connection, name: str) -> bool:
    return connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


class RowLinks:
    """Lookups between the row id a mark names and the row id in the latest import."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self._linked = _has_table(connection, ROW_LINK_TABLE)
        self._waiting = _has_table(connection, WAITING_TABLE)
        self._marked = self._linked and "unproven_at" in _link_columns(connection)

    def _id(self, wanted: str, given: str, target_type: str, row_id: str) -> str:
        if not self._linked:
            return row_id
        row = self._connection.execute(
            f"SELECT {wanted} FROM {ROW_LINK_TABLE} WHERE target_type = ? AND {given} = ?", (target_type, row_id)
        ).fetchone()
        return str(row[0]) if row is not None else row_id

    def current(self, target_type: str, target_id: str) -> str:
        """The latest import's id of the row a mark names."""
        return self._id("current_id", "target_id", target_type, target_id)

    def named(self, target_type: str, current_id: str) -> str:
        """The id marks use for a row of the latest import."""
        return self._id("target_id", "current_id", target_type, current_id)

    def waits(self, target_type: str, target_id: str) -> bool:
        """Whether a decision stays on its earlier row until the next run has read its file."""
        return self._waiting and self._connection.execute(
            f"SELECT 1 FROM {WAITING_TABLE} WHERE target_type = ? AND target_id = ?", (target_type, target_id)
        ).fetchone() is not None

    def unproven(self, case_id: str, target_type: str, target_id: str) -> bool:
        """Whether the verdict of a mark was carried over to a file that is not shown to be the same one, and not given again since."""
        if not self._marked:
            return False
        row = self._connection.execute(
            f"SELECT unproven_at FROM {ROW_LINK_TABLE} WHERE target_type = ? AND target_id = ?", (target_type, target_id)
        ).fetchone()
        return row is not None and row[0] is not None and verdict_given_at(self._connection, case_id, target_type, target_id) <= str(row[0])


def _link_columns(connection: sqlite3.Connection) -> set[str]:
    return {str(row[1]) for row in connection.execute(f"PRAGMA table_info({ROW_LINK_TABLE})")}


def _artifact_details(data: Mapping[str, object]) -> dict[str, object]:
    shared, own = data.get(SHARED_DETAILS_KEY), data.get("details")
    details = {**(shared if isinstance(shared, Mapping) else {}), **(own if isinstance(own, Mapping) else {})}
    details.pop("parser_version", None)
    return details


def _compared_details(details: dict[str, object], text: str) -> object:
    """``details`` of a row stored as ``text``, without what names the engine or the copy of the evidence file that was read."""
    from ..review_carryover.comparison import (
        _without_engine_provenance,
        without_copy_identity,
    )

    # WHY: evidence: few rows name a database file, and an import can hold a million rows.
    clean = without_copy_identity if '"st_ino"' in text else _without_engine_provenance
    return clean({"details": details})["details"]  # type: ignore[index]


def _artifact_keys(row: sqlite3.Row, *, same_evidence: bool) -> list[object]:
    text = artifact_row_data_json(row)
    data = json.loads(text)
    details = _artifact_details(data)
    if row["parser_name"] == _INDICATOR_PARSER:
        raw = details.get("raw") if isinstance(details.get("raw"), Mapping) else {}
        return [["indicator", row["artifact_type"], raw.get("type"), raw.get("value"), raw.get("rule_id")]]
    locator = data.pop("source_locator", None)
    named = [(locator or {}).get("output_name"), row["artifact_type"], data.get("path"), row["title"]]
    whole_row = data.get("indexed_row_sha256") or stable_payload_sha256(data)
    keys: list[object] = [[*named, whole_row], [*named, {"details": _compared_details(details, text)}]]
    # WHY: imports of older versions stored only the varying evidence values of a row, not those its type shares.
    return [*keys, [*named, data.get("details")]] if same_evidence else keys


def _file_keys(row: sqlite3.Row, *, same_evidence: bool) -> list[object]:
    # WHY: a path names one file whatever a newer build reads about it; with changed evidence ``_judge`` compares the content.
    content = [row[name] for name in ("size_bytes", "modified_at", "hash_md5", "hash_sha1", "hash_sha256", "is_deleted", "source_offset")]
    return [[row["normalized_path"], content], [row["normalized_path"], row["is_deleted"], row["source_offset"]]]


def _linked_file_path(row: sqlite3.Row, shown: str) -> str:
    """``shown`` as the OS gave it: the plain text of a column can stand for two different names."""
    return stored_path(shown, str(row["file_key"])) if shown == row["file_path"] else shown


def _document_keys(row: sqlite3.Row, *, same_evidence: bool) -> list[object]:
    named = [row["field_name"], row["title"], _linked_file_path(row, str(row["file_path"]))]
    return [[*named, row["body"]], named]


def _event_keys(row: sqlite3.Row, *, same_evidence: bool) -> list[object]:
    named = [row[name] for name in ("event_type", "timestamp", "timestamp_kind", "timezone", "source")]
    named.append(_linked_file_path(row, str(row["target"])))
    keys: list[object] = [[*named, row["description"]]]
    return [*keys, named] if same_evidence else keys


_KEYS: dict[str, Callable[..., list[object]]] = {
    "file_record": _file_keys, "indexed_document": _document_keys, "artifact": _artifact_keys, "event": _event_keys,
}


def _rows(connection: sqlite3.Connection, table: str, source_id: int, artifact_types: set[str]) -> Iterator[sqlite3.Row]:
    where, params = "r.evidence_source_id = ?", [source_id]
    columns = "r.*"
    join = ""
    if table == "artifact":
        columns = f"r.id, r.artifact_type, r.parser_name, r.title, {artifact_data_select_sql(connection, 'r')}"
        where += f" AND r.artifact_type IN ({', '.join('?' for _ in artifact_types)})"
        params.extend(sorted(artifact_types))  # type: ignore[arg-type]
    elif table in ("indexed_document", "event"):
        columns = "r.*, COALESCE(f.path, '') AS file_path, COALESCE(f.normalized_path, '') AS file_key"
        join = " LEFT JOIN file_record f ON f.id = r.file_record_id"
    return connection.execute(f"SELECT {columns} FROM {table} r{join} WHERE {where} ORDER BY r.id", params)


def link_marked_rows(
    connection: sqlite3.Connection, case_id: str, previous: int, current: int, *, history: ImportEvidence, linked_at: str,
    only: Collection[tuple[str, str]] | None = None,
) -> dict[str, object]:
    """Link every row of import ``previous`` that a mark, report item or note names to the same row of ``current``.

    A row is followed when the same number of rows hold its identity in both imports (copies keep their order).
    Returns ``{"linked": n, "not_linked": [{target_type, target_id, title, evidence, reason}]}``; the decisions stay as they are.
    ``evidence`` says how the file compares when it is another one, or not shown to be the same (:func:`~.import_evidence.compare_files`).
    ``unproven`` lists the linked decisions of that kind (:func:`~.import_evidence.carries_unproven`). ``only``: the decisions to follow.
    """
    links = RowLinks(connection)
    named: dict[str, dict[int, str]] = {}
    for target_type, target_id in named_targets(connection, case_id):
        if only is not None and (target_type, target_id) not in only:
            continue
        row_id = int(links.current(target_type, target_id))
        if connection.execute(f"SELECT 1 FROM {target_type} WHERE id = ? AND evidence_source_id = ?", (row_id, previous)).fetchone():
            named.setdefault(target_type, {})[row_id] = target_id
    linked = 0
    result: dict[str, list[dict[str, object]]] = {"not_linked": [], "unproven": []}
    for table, targets in named.items():
        judged: dict[int, str] = {}
        same = history.same(previous, current)
        found = follow_rows(connection, table, targets, previous, current, same_evidence=same, judged=judged, history=history)
        for row_id, target_id in targets.items():
            new_id, evidence = found.get(row_id), judged.get(row_id)
            entry = _entry(connection, table, target_id, row_id, evidence)
            if new_id is not None and only is not None and _has_decision(connection, table, new_id):
                # WHY: provenance: the examiner has judged the new row since; an earlier decision does not take its place.
                entry["reason"], new_id = "새 행에 이미 판정이 있습니다", None
            if new_id is None:
                result["not_linked"].append(entry)
                continue
            if evidence:
                result["unproven"].append(entry)
            _link(connection, table, target_id, new_id, linked_at, unproven=bool(evidence))
            linked += 1
            if same and (files := _files_of(connection, table, row_id, new_id)) is not None:
                history.hand_on_digest(*files)
    return {"linked": linked, "not_linked": result["not_linked"], **({"unproven": result["unproven"]} if result["unproven"] else {})}


def _has_decision(connection: sqlite3.Connection, table: str, row_id: int) -> bool:
    found = connection.execute("SELECT 1 FROM review_mark WHERE target_type = ? AND target_id = ?", (table, str(row_id))).fetchone()
    return found is not None or RowLinks(connection).named(table, str(row_id)) != str(row_id)


def _files_of(connection: sqlite3.Connection, table: str, old: int, new: int) -> tuple[int, int] | None:
    """The file records that two rows about a whole file name."""
    if table == "file_record":
        return old, new
    if table == "event" or (table == "artifact" and not describes_file(connection, old)):
        return None
    files = [connection.execute(f"SELECT file_record_id FROM {table} WHERE id = ?", (row_id,)).fetchone()[0] for row_id in (old, new)]
    return None if None in files else (int(files[0]), int(files[1]))


def carry_decisions(
    connection: sqlite3.Connection, case_id: str, previous: int, current: int, *, history: ImportEvidence, linked_at: str,
) -> dict[str, object]:
    """:func:`link_marked_rows` after :func:`check_earlier_links`, with the decisions that stay behind since an earlier run; empty when nothing is to say.

    ``previous`` is ``current`` when the run kept the earlier import. A decision whose file was not read is followed from its own import again."""
    steps = [check_earlier_links(connection, case_id, history, checked_at=linked_at)]
    waiting = _waiting_decisions(connection, case_id)
    if previous != current:
        steps.append(link_marked_rows(connection, case_id, previous, current, history=history, linked_at=linked_at))
    for source, targets in waiting.items():
        if source not in (previous, current):
            steps.append(link_marked_rows(connection, case_id, source, current, history=history, linked_at=linked_at, only=targets))
    marks: dict[str, object] = {"linked": sum(step.get("linked", 0) for step in steps), "not_linked": []}  # type: ignore[misc, arg-type]
    for name in ("not_linked", "unproven"):
        if entries := [entry for step in steps for entry in step.get(name) or []]:  # type: ignore[attr-defined]
            marks[name] = entries
    unread = [entry for entry in marks["not_linked"] if entry.get("evidence") == UNREAD]  # type: ignore[attr-defined]
    _keep_waiting(connection, case_id, [(str(entry["target_type"]), str(entry["target_id"])) for entry in unread])
    reported = {(entry["target_type"], entry["target_id"]) for name in ("not_linked", "unproven") for entry in marks.get(name) or []}  # type: ignore[attr-defined]
    if left := still_not_linked(connection, case_id, current, reported):
        marks["still_not_linked"] = left
    return marks if marks["linked"] or any(marks.get(name) for name in ("not_linked", "unproven", "still_not_linked")) else {}


def _waiting_decisions(connection: sqlite3.Connection, case_id: str) -> dict[int, set[tuple[str, str]]]:
    """The decisions left on an earlier import because their file was not read, by that import."""
    found: dict[int, set[tuple[str, str]]] = {}
    if _has_table(connection, WAITING_TABLE):
        links = RowLinks(connection)
        for row in connection.execute(f"SELECT target_type, target_id FROM {WAITING_TABLE} WHERE case_id = ?", (case_id,)).fetchall():
            source = _source_of(connection, str(row[0]), int(links.current(str(row[0]), str(row[1]))))
            if source is not None:
                found.setdefault(source, set()).add((str(row[0]), str(row[1])))
    return found


def _keep_waiting(connection: sqlite3.Connection, case_id: str, targets: list[tuple[str, str]]) -> None:
    if not targets and not _has_table(connection, WAITING_TABLE):
        return
    connection.execute(
        f"CREATE TABLE IF NOT EXISTS {WAITING_TABLE} (case_id TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, PRIMARY KEY (case_id, target_type, target_id))"
    )
    connection.execute(f"DELETE FROM {WAITING_TABLE} WHERE case_id = ?", (case_id,))
    connection.executemany(f"INSERT INTO {WAITING_TABLE} VALUES (?, ?, ?)", [(case_id, *target) for target in targets])


def named_targets(connection: sqlite3.Connection, case_id: str, *, active: bool = False) -> list[tuple[str, str]]:
    """The rows that marks, report items and notes of a case name; ``active``: only those of marks and notes in force."""
    if active:
        names = f"SELECT target_type, target_id FROM review_mark WHERE case_id = :case AND {ACTIVE_MARK_SQL}"
    else:
        names = " UNION ".join(f"SELECT target_type, target_id FROM {table} WHERE case_id = :case" for table in _TARGET_TABLES[:3])
    if _has_table(connection, "case_memory_source"):
        names += " UNION SELECT s.target_type, s.target_id FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id WHERE e.case_id = :case"
        names += " AND e.state = 'active'" if active else ""
    rows = connection.execute(names, {"case": case_id}).fetchall()
    return [(str(row[0]), str(row[1])) for row in rows if row[0] in _ROW_TABLES and str(row[1]).isdigit()]


def _entry(connection: sqlite3.Connection, table: str, target_id: str, row_id: int, evidence: str | None) -> dict[str, object]:
    return {
        "target_type": table, "target_id": target_id, "title": _shown_name(connection, table, row_id),
        **({"evidence": evidence} if evidence else {}), "reason": NOT_LINKED_REASONS[evidence],
    }


def check_earlier_links(connection: sqlite3.Connection, case_id: str, history: ImportEvidence, *, checked_at: str) -> dict[str, list[dict[str, object]]]:
    """Compare the rows that an earlier version linked with the rows the decisions were made on, once for each link.

    WHY: provenance: that version compared the evidence with the last run, not with the import a decision was made on. A link to
    another content is undone and reported. One that no digest confirms stays, marked and reported, when nothing differs. One whose
    file was not read is taken off, too: the next run follows the decision from its own row (:data:`WAITING_TABLE`)."""
    result: dict[str, list[dict[str, object]]] = {"not_linked": [], "unproven": []}
    if not _has_table(connection, ROW_LINK_TABLE):
        return result
    _link_table(connection)
    unchecked = {
        (str(row[0]), str(row[1])): int(row[2])
        for row in connection.execute(f"SELECT target_type, target_id, current_id FROM {ROW_LINK_TABLE} WHERE checked_at IS NULL")
    }
    proofs_kept: set[int] = set()
    for target_type, target_id in named_targets(connection, case_id) if unchecked else ():
        if (target_type, target_id) not in unchecked:
            continue
        old, new = int(target_id), unchecked[target_type, target_id]
        sources = [_source_of(connection, target_type, row_id) for row_id in (old, new)]
        state: str | None = None
        kept = None not in sources
        if kept:
            first, last = int(sources[0]), int(sources[1])  # type: ignore[arg-type]
            for source in {first, last} - proofs_kept:
                history.keep_proofs(source)
                proofs_kept.add(source)
            decided = _import_decided_on(connection, case_id, target_type, target_id, first)
            state = _Judge(connection, target_type, history).same_row(old, new) if history.same_imports(first, decided) else UNPROVEN
            if history.same_imports(decided, last) and (decided != first or state not in (CHANGED, UNREAD)):
                state = SAME
            kept = state in (SAME, UNPROVEN)
        evidence = None if state == SAME else state
        if evidence or not kept:
            result["unproven" if kept else "not_linked"].append(_entry(connection, target_type, target_id, old, evidence))
        if kept:
            connection.execute(
                f"UPDATE {ROW_LINK_TABLE} SET checked_at = ?, unproven_at = COALESCE(unproven_at, ?) WHERE target_type = ? AND target_id = ?",
                (checked_at, checked_at if evidence else None, target_type, target_id),
            )
        else:
            connection.execute(f"DELETE FROM {ROW_LINK_TABLE} WHERE target_type = ? AND target_id = ?", (target_type, target_id))
    return result


def _source_of(connection: sqlite3.Connection, table: str, row_id: int) -> int | None:
    row = connection.execute(f"SELECT evidence_source_id FROM {table} WHERE id = ?", (row_id,)).fetchone()
    return int(row[0]) if row is not None and row[0] is not None else None


def _import_decided_on(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str, first: int) -> int:
    """The import whose rows were shown when the verdict on a row was last given; ``first``, that of the row itself, without a mark.

    WHY: evidence: a tag, a note or the report flag set later says nothing about the content of the row then shown."""
    given_at = verdict_given_at(connection, case_id, target_type, target_id)
    if not given_at:
        return first
    shown = connection.execute(
        "SELECT MAX(id) FROM evidence_source WHERE added_at <= ? AND id >= ? AND original_path = (SELECT original_path FROM evidence_source WHERE id = ?)",
        (given_at, first, first),
    ).fetchone()[0]
    return int(shown) if shown is not None else first


def still_not_linked(connection: sqlite3.Connection, case_id: str, current: int, reported: Collection[tuple[object, object]]) -> list[dict[str, object]]:
    """The decisions in force on rows of earlier imports of this evidence path that import ``current`` does not hold, apart from ``reported``."""
    links, found = RowLinks(connection), []
    for target_type, target_id in named_targets(connection, case_id, active=True):
        row_id = int(links.current(target_type, target_id))
        earlier = connection.execute(
            f"SELECT 1 FROM {target_type} r JOIN evidence_source s ON s.id = r.evidence_source_id WHERE r.id = ? AND s.id < ? "
            "AND s.original_path = (SELECT original_path FROM evidence_source WHERE id = ?)", (row_id, current, current),
        ).fetchone()
        if earlier is not None and (target_type, target_id) not in reported:
            found.append({"target_type": target_type, "target_id": target_id, "title": _shown_name(connection, target_type, row_id)})
    return found


NOT_LINKED_REASONS = {
    None: "새 산출물에 이 증거 행이 없거나 같은 행이 둘 이상입니다",
    CHANGED: "증거 파일의 내용이 바뀌었습니다",
    UNREAD: UNREAD_REASON,
    UNPROVEN: f"{UNPROVEN_TEXT}: 경로와 크기는 같지만 비교할 해시가 없습니다",
    RETIMED: f"{UNPROVEN_TEXT}: 경로와 크기는 같지만 수정 시각이 다르고 비교할 해시가 없습니다",
}


def _shown_name(connection: sqlite3.Connection, table: str, row_id: int) -> str:
    column = {"file_record": "path", "indexed_document": "title", "artifact": "title", "event": "description"}[table]
    name = str(connection.execute(f"SELECT {column} FROM {table} WHERE id = ?", (row_id,)).fetchone()[0] or "")
    return name.replace("\\", "/").rsplit("/", 1)[-1] if table == "file_record" else name


def _link_table(connection: sqlite3.Connection) -> None:
    connection.execute(
        f"CREATE TABLE IF NOT EXISTS {ROW_LINK_TABLE} (target_type TEXT NOT NULL, target_id TEXT NOT NULL, current_id TEXT NOT NULL, "
        "linked_at TEXT NOT NULL, unproven_at TEXT, checked_at TEXT, PRIMARY KEY (target_type, target_id), UNIQUE (target_type, current_id))"
    )
    for column in {"unproven_at", "checked_at"} - _link_columns(connection):
        connection.execute(f"ALTER TABLE {ROW_LINK_TABLE} ADD COLUMN {column} TEXT")


def _link(connection: sqlite3.Connection, table: str, target_id: str, new_id: int, linked_at: str, *, unproven: bool) -> None:
    _link_table(connection)
    earlier = connection.execute(f"SELECT unproven_at FROM {ROW_LINK_TABLE} WHERE target_type = ? AND target_id = ?", (table, target_id)).fetchone()
    # WHY: provenance: a later run that proves its own file the same says nothing about the step before it.
    unproven_at = linked_at if unproven else earlier[0] if earlier is not None else None
    connection.execute(
        f"INSERT OR REPLACE INTO {ROW_LINK_TABLE} (target_type, target_id, current_id, linked_at, unproven_at, checked_at) VALUES (?, ?, ?, ?, ?, ?)",
        (table, target_id, str(new_id), linked_at, unproven_at, linked_at),
    )


def follow_rows(
    connection: sqlite3.Connection, table: str, targets: Collection[int], previous: int, current: int, *, same_evidence: bool,
    judged: dict[int, str] | None = None, history: ImportEvidence | None = None,
) -> dict[int, int]:
    """``{row id in previous: row id in current}`` of the targets whose identity both imports hold equally often.

    Without ``same_evidence``, a file, document or file event is followed only when its file is shown to be the same, an event of an
    artifact row only to the same record, and an artifact row that describes its file as that file is. ``judged`` gets the targets
    whose file changed or is not shown to be the same.
    With ``same_evidence``, or on a file that is shown to be the same (``history``), an artifact row a newer parser reads differently
    is followed too (:func:`_follow_reread_rows`)."""
    if same_evidence or history is None or table not in ("artifact", "event"):
        return _follow_rows(connection, table, targets, previous, current, same_evidence=same_evidence, judged=judged, history=history)
    unchanged, unread = _Judge(connection, table, history).on_same_files(targets, current)
    found = _follow_rows(connection, table, unchanged, previous, current, same_evidence=True) if unchanged else {}
    rest = [row_id for row_id in targets if row_id not in found]
    if rest:
        taken = set(found.values())
        others = _follow_rows(connection, table, rest, previous, current, same_evidence=False, judged=judged, history=history)
        found.update((row_id, new_id) for row_id, new_id in others.items() if new_id not in taken)
    if judged is not None:
        judged.update(dict.fromkeys((row_id for row_id in unread if row_id not in found), UNREAD))
    return found


def _follow_rows(
    connection: sqlite3.Connection, table: str, targets: Collection[int], previous: int, current: int, *, same_evidence: bool,
    judged: dict[int, str] | None = None, history: ImportEvidence | None = None,
) -> dict[int, int]:
    """:func:`follow_rows` by one rule for all targets."""
    keys_of = _KEYS[table]
    artifact_types: set[str] = set()
    if table == "artifact":
        types = "SELECT DISTINCT artifact_type FROM artifact WHERE id IN (SELECT value FROM json_each(?))"
        artifact_types = {str(row[0]) for row in connection.execute(types, (json.dumps(list(targets)),))}

    def digests_of(row: sqlite3.Row) -> list[str]:
        return [stable_payload_sha256([level, key]) for level, key in enumerate(keys_of(row, same_evidence=same_evidence))]

    judge = None if same_evidence else _Judge(connection, table, history)
    digests = {
        int(row["id"]): digests_of(row) for row in _rows(connection, table, previous, artifact_types) if int(row["id"]) in targets
    }
    wanted = {digest for row_digests in digests.values() for digest in row_digests}

    def holders(source_id: int) -> dict[str, list[int]]:
        found: dict[str, list[int]] = {}
        for row in _rows(connection, table, source_id, artifact_types):
            for digest in digests_of(row):
                if digest in wanted:
                    found.setdefault(digest, []).append(int(row["id"]))
        return found

    before, after = holders(previous), holders(current)
    found: dict[int, int] = {}
    for row_id, row_digests in digests.items():
        for digest in row_digests:
            old, new = before[digest], after.get(digest, [])
            if judge is not None and table == "event":
                old, new = judge.same_records(row_id, old), judge.same_records(row_id, new)
            if new and len(old) == len(new):
                found[row_id] = new[old.index(row_id)]
                break
        if judge is not None and table == "artifact" and (new_row := judge.row_of_same_file(row_id, current)) is not None:
            found[row_id] = new_row
        if judge is not None and row_id in found and not judge.same_file(row_id, found[row_id], judged if judged is not None else {}):
            del found[row_id]
    if table == "artifact" and same_evidence and len(found) < len(digests):
        rest = {row_id for row_id in digests if row_id not in found}
        found.update(_follow_reread_rows(connection, rest, previous, current, artifact_types))
    return found


_ABOUT_FILE = re.compile(r"^(archive|document|file|media)-|-(database|db|file|hive|image|inventory|metadata|source|store)$")


class _Judge:
    """What tells two rows with equal names apart on evidence that is not shown to be the same as a whole."""

    def __init__(self, connection: sqlite3.Connection, table: str, history: ImportEvidence | None) -> None:
        self._connection = connection
        self._table = table
        self._compare = history.compare if history is not None else lambda old, new: compare_files(connection, old, new)
        self._records: dict[int, _Record | None] = {}

    def _row(self, row_id: int) -> sqlite3.Row:
        columns = {
            "file_record": "id AS file_id", "indexed_document": "file_record_id AS file_id, body", "event": "file_record_id AS file_id, artifact_id",
            "artifact": "file_record_id AS file_id, artifact_type, evidence_source_id",
        }
        return self._connection.execute(f"SELECT {columns[self._table]} FROM {self._table} WHERE id = ?", (row_id,)).fetchone()

    def on_same_files(self, targets: Collection[int], current: int) -> tuple[list[int], list[int]]:
        """The targets whose evidence file import ``current`` holds unchanged, and those whose file was not read."""
        states: dict[int, str] = {}
        folders: dict[str, bool] = {}
        found, unread = [], []
        for row_id in targets:
            file_id = self._row(row_id)["file_id"]
            if file_id is None and (record := self._record(row_id) if self._table == "event" else self._record_of(row_id)) is not None:
                folder = normalize_path_for_db(record.group[2]).rstrip("/")
                if folder not in folders:
                    folders[folder] = bool(folder) and self._same_folder(folder, row_id, current)
                if folders[folder]:
                    found.append(row_id)
            if file_id is not None and file_id not in states:
                new = self._connection.execute(
                    "SELECT n.id FROM file_record o JOIN file_record n ON n.case_id = o.case_id AND n.normalized_path = o.normalized_path "
                    "AND n.is_deleted = o.is_deleted WHERE o.id = ? AND n.evidence_source_id = ? LIMIT 2", (file_id, current),
                ).fetchall()
                states[file_id] = self._compare(file_id, new[0][0]) if len(new) == 1 else UNPROVEN
            if file_id is not None and states[file_id] in (SAME, UNREAD):
                (found if states[file_id] == SAME else unread).append(row_id)
        return found, unread

    def _same_folder(self, folder: str, row_id: int, current: int) -> bool:
        """Whether both imports hold the same files below a folder, each with an equal digest."""
        place = self._connection.execute(f"SELECT case_id, evidence_source_id FROM {self._table} WHERE id = ?", (row_id,)).fetchone()
        held = []
        for source in (place["evidence_source_id"], current):
            rows = self._connection.execute(
                "SELECT id, normalized_path, is_deleted FROM file_record WHERE case_id = ? AND evidence_source_id = ? AND normalized_path > ? AND normalized_path < ? "
                "LIMIT ?", (place["case_id"], source, f"{folder}/", f"{folder}0", FINGERPRINT_FILE_LIMIT + 1),
            ).fetchall()
            held.append({(row["normalized_path"], row["is_deleted"]): file_digest(self._connection, row["id"]) for row in rows})
            # WHY: evidence: a fingerprint has the digests of this many files; a larger folder is never shown to be the same.
            if not rows or len(rows) > FINGERPRINT_FILE_LIMIT or len(held[-1]) != len(rows):
                return False
        old, new = held
        return old.keys() == new.keys() and all(digest is not None and digest == new[key] for key, digest in old.items())

    def same_file(self, old: int, new: int, judged: dict[int, str]) -> bool:
        """Whether the file of two rows with one identity is the same, or may count as such."""
        state = self._file(old, new)
        if state != SAME:
            judged[old] = state
        return state == SAME or (state == UNPROVEN and carries_unproven())

    def same_row(self, old: int, new: int) -> str | None:
        """How the file of two rows that an earlier version linked compares; ``None`` when they are not one evidence row."""
        if self._table in ("artifact", "event"):
            table = self._table
            files = [self._row(row_id)["file_id"] for row_id in (old, new)]
            if None not in files and self._compare(*files) == SAME:
                return SAME
            rows = [next(row for row in _rows(self._connection, table, *self._place(row_id)) if row["id"] == row_id) for row_id in (old, new)]
            before, after = (_KEYS[table](row, same_evidence=False) for row in rows)
            agree = any(a == b for a, b in zip(before, after)) and (table == "artifact" or self.same_records(old, [new]) == [new])
            if not agree and (table == "event" or self.row_of_same_file(old, self._place(new)[0]) != new):
                return None
        return self._file(old, new)

    def _place(self, row_id: int) -> tuple[int, set[str]]:
        columns = "evidence_source_id, artifact_type" if self._table == "artifact" else "evidence_source_id, ''"
        row = self._connection.execute(f"SELECT {columns} FROM {self._table} WHERE id = ?", (row_id,)).fetchone()
        return int(row[0]), {str(row[1])}

    def _file(self, old: int, new: int) -> str:
        before, after = self._row(old), self._row(new)
        if self._table == "event" and before["artifact_id"] is not None:
            return SAME
        if self._table == "artifact" and not (_ABOUT_FILE.search(before["artifact_type"]) and self._describes_file(old)):
            return SAME
        if before["file_id"] is None or after["file_id"] is None:
            # WHY: evidence: the time and text of an event name it; a document without a file record has only its path and text.
            return UNPROVEN if self._table == "indexed_document" else SAME
        state = self._compare(before["file_id"], after["file_id"])
        if state in (SAME, CHANGED) or self._table == "file_record":
            return state
        if self._table == "event":
            return SAME
        if self._table == "artifact":
            digests = [_source_digest(self._record_of(row_id)) for row_id in (old, new)]
            return state if None in digests else SAME if digests[0] == digests[1] else CHANGED
        return CHANGED if before["body"] != after["body"] else state

    def _describes_file(self, row_id: int) -> bool:
        """Whether an artifact row is the only one of its type for its file and names no record of it."""
        row, record = self._row(row_id), self._record_of(row_id)
        if row["file_id"] is None or record is None or _named(record, "name"):
            return False
        alone = "SELECT COUNT(*) FROM artifact WHERE evidence_source_id = ? AND artifact_type = ? AND file_record_id = ?"
        return bool(self._connection.execute(alone, (row["evidence_source_id"], row["artifact_type"], row["file_id"])).fetchone()[0] == 1)

    def row_of_same_file(self, row_id: int, current: int) -> int | None:
        """The row of ``current`` that describes the same unchanged file as an artifact row, whatever a newer build reads about it."""
        if not self._describes_file(row_id):
            return None
        row = self._row(row_id)
        found = self._connection.execute(
            "SELECT r.id, r.file_record_id FROM artifact r JOIN file_record f ON f.id = r.file_record_id WHERE r.evidence_source_id = ? AND r.artifact_type = ? "
            "AND f.case_id = r.case_id AND f.normalized_path = (SELECT normalized_path FROM file_record WHERE id = ?) LIMIT 2",
            (current, row["artifact_type"], row["file_id"]),
        ).fetchall()
        return int(found[0][0]) if len(found) == 1 and self._compare(row["file_id"], found[0][1]) == SAME else None

    def same_records(self, row_id: int, events: list[int]) -> list[int]:
        """The ``events`` whose artifact rows name the record of event ``row_id``: the same names, numbers and times."""
        wanted = self._record(row_id)
        return events if wanted is None else [event for event in events if event == row_id or _names_agree(wanted, self._record(event))]

    def _record(self, event_id: int) -> _Record | None:
        artifact_id = self._row(event_id)["artifact_id"]
        return self._record_of(artifact_id) if artifact_id is not None else None

    def _record_of(self, artifact_id: int) -> _Record | None:
        if artifact_id not in self._records:
            select = artifact_data_select_sql(self._connection)
            row = self._connection.execute(f"SELECT id, artifact_type, parser_name, title, {select} FROM artifact WHERE id = ?", (artifact_id,)).fetchone()
            self._records[artifact_id] = _record(row)
        return self._records[artifact_id]


def describes_file(connection: sqlite3.Connection, artifact_id: int) -> bool:
    """Whether an artifact row is about its evidence file as a whole, not about a record in it."""
    return _Judge(connection, "artifact", None)._describes_file(artifact_id)


def _source_digest(record: _Record | None) -> str | None:
    """The SHA-256 of its file that an artifact row records."""
    digest = record.values.get("source_hashes.sha256") if record is not None else None
    return str(digest).lower() if digest else None


def _names_agree(old: _Record, new: _Record | None) -> bool:
    if new is None or old.group != new.group:
        return False
    told = {field: value for field, value in old.values.items() if _kind(field) and not _is_empty(value)}
    return _agree(told, new.values)


_TIME = re.compile(r"(^|_)(timestamp|time|date|at|filetime)(_utc|_100ns)?$")
# WHY: every row of the evidence file has to be read; above this number the marks are reported, not searched for.
REREAD_GROUP_ROWS_MAX = 200_000

_Group = tuple[str, str, str]


class _Record(NamedTuple):
    """What an artifact row records of the evidence, without what the program derives from it."""

    group: _Group
    title: str
    values: dict[str, object]


def _is_derived(name: str, value: object, beside: Mapping[object, object]) -> bool:
    if name in DERIVED_BLOCKS:
        return isinstance(value, Mapping) or (isinstance(value, list) and all(isinstance(item, Mapping) for item in value))
    return name in DERIVED_VALUES or (name in DERIVED_LABELS and name.removesuffix("_label") in beside)


def _leaves(value: object, path: str = "") -> Iterator[tuple[str, object]]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not _is_derived(str(key), item, value):
                yield from _leaves(item, f"{path}.{key}" if path else str(key))
    else:
        yield path, value


def _is_empty(value: object) -> bool:
    return value is None or value == "" or value == []


def _record(row: sqlite3.Row, groups: Collection[_Group] | None = None) -> _Record | None:
    """The record of an artifact row; ``None`` for a row outside ``groups``, whose values are not read."""
    text = artifact_row_data_json(row)
    data = json.loads(text)
    output = (data.get("source_locator") or {}).get("output_name")
    group = (str(output), str(row["artifact_type"]), str(data.get("path")))
    if row["parser_name"] == _INDICATOR_PARSER or (groups is not None and group not in groups):
        return None
    return _Record(group, str(row["title"]), dict(_leaves(_compared_details(_artifact_details(data), text))))


def _agree(old: Mapping[str, object], new: Mapping[str, object]) -> bool:
    """Whether every value both rows record is equal; one the older parser could not decode says nothing."""
    for field, value in old.items():
        other = new.get(field)
        if other != value and not _is_empty(value) and not _is_empty(other) and not (isinstance(value, str) and "\ufffd" in value):
            return False
    return True


@lru_cache(maxsize=4096)
def _kind(field: str) -> str:
    """``name`` (record numbers too), ``time`` or ``""`` for the last part of a field path."""
    name = field.rsplit(".", 1)[-1]
    if name in RECORD_NAMES or name in RECORD_NUMBERS:
        return "name"
    return "time" if _TIME.search(name) else ""


def _named(record: _Record, kind: str) -> list[tuple[str, object]]:
    """The recorded names and numbers, or times, that say which record of its file a row is."""
    path = record.group[2].replace("\\", "/").casefold()
    container = (path, path.rsplit("/", 1)[-1])
    return [
        (field, value)
        for field, value in record.values.items()
        if _kind(field) == kind and isinstance(value, (str, int, float)) and not isinstance(value, bool)
        and value != "" and str(value).replace("\\", "/").casefold() not in container and "\ufffd" not in str(value)
    ]


def _same_record(old: _Record, new: _Record, *, only_rows: bool) -> bool:
    """A shared name or number of the record itself, and a shared time if both record times.

    Rows that share none are the same only when each is the one row of its type for the file and both record the same
    evidence fields with the same values."""
    times = [{str(value) for _field, value in _named(record, "time")} for record in (old, new)]
    if all(times) and times[0].isdisjoint(times[1]):
        return False
    if any(new.values.get(field) == value for field, value in _named(old, "name")):
        return True
    return only_rows and old.title == new.title and old.values == new.values


def _candidates(
    connection: sqlite3.Connection, source_id: int, artifact_types: set[str], wanted: Mapping[int, _Record], *, wanted_is_old: bool
) -> tuple[dict[int, dict[int, _Record]], Counter[_Group]]:
    """The rows of an import that no value tells apart from each ``wanted`` record (two at most), and the rows of its group."""
    by_value: dict[_Group, dict[str, dict[object, list[int]]]] = {}
    for row_id, record in wanted.items():
        # WHY: a row of the evidence file that disagrees in this value is no candidate, so most rows need no comparison.
        field, value = next(iter([*_named(record, "name"), *_named(record, "time")]), ("", ""))
        by_value.setdefault(record.group, {}).setdefault(field, {}).setdefault(value, []).append(row_id)
    found: dict[int, dict[int, _Record]] = {row_id: {} for row_id in wanted}
    rows: Counter[_Group] = Counter()
    for row in _rows(connection, "artifact", source_id, artifact_types):
        record = _record(row, by_value)
        if record is None:
            continue
        rows[record.group] += 1
        for field, values in by_value[record.group].items():
            value = record.values.get(field)
            undecoded = not wanted_is_old and isinstance(value, str) and "\ufffd" in value
            if _is_empty(value) or undecoded:
                near = [row_id for ids in values.values() for row_id in ids]
            else:
                near = values.get(value, []) if isinstance(value, Hashable) else []
            for row_id in near:
                old, new = (wanted[row_id], record) if wanted_is_old else (record, wanted[row_id])
                if len(found[row_id]) < 2 and _agree(old.values, new.values):
                    found[row_id][int(row["id"])] = record
    return found, rows


def _follow_reread_rows(
    connection: sqlite3.Connection, targets: Collection[int], previous: int, current: int, artifact_types: set[str]
) -> dict[int, int]:
    """Artifact rows whose recorded values a newer parser version reads differently, on unchanged evidence.

    Followed: a row and the only row of the same output, type and path that agrees with it in every evidence value both
    record, when they share a name or a record number, and a time if both record times. A row about the file itself, which
    records no name, is followed when it is the only one of its type for the file in both imports.
    May differ: values only one of them records, values the older parser could not decode, and what the program derives,
    counts or states about the row (``_DERIVED_NAME``).
    Not followed: a row with another corrected evidence value, a row with a second candidate on either side, and a row of
    a file with more than ``REREAD_GROUP_ROWS_MAX`` rows. The position of a row in its file never decides."""
    wanted = {
        int(row["id"]): record
        for row in _rows(connection, "artifact", previous, artifact_types)
        if int(row["id"]) in targets and (record := _record(row)) is not None
    }
    after, rows_after = _candidates(connection, current, artifact_types, wanted, wanted_is_old=True)
    single = {row_id: next(iter(rows.items())) for row_id, rows in after.items() if len(rows) == 1}
    before, rows_before = _candidates(connection, previous, artifact_types, dict(single.values()), wanted_is_old=False)
    found: dict[int, int] = {}
    for row_id, (other, record) in single.items():
        rows = max(rows_after[record.group], rows_before[record.group])
        if rows <= REREAD_GROUP_ROWS_MAX and list(before[other]) == [row_id]:
            if _same_record(wanted[row_id], record, only_rows=rows == 1):
                found[row_id] = other
    return found
