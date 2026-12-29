"""Rows of earlier imports that a later import of the same evidence into the same case holds again, value for value.

A resumed run whose outputs changed (rules, mode, program version) is imported next to its earlier import. A row
whose every stored value is the same in the later import is recorded here, one for one, and the case search and the
CASE export leave it out; which file record it is linked to does not count when it names its file itself. Where both
imports are proven to have read the same evidence, a row is also recorded when one later row has every value of it, with
the same rule hits, and only adds others: a new parser version changes its own name, hashes and positions too. A row that states anything else stays: shown twice is
better than not shown. Nothing is deleted.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter, deque
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from typing import TypeVar

from ..evidence_text import path_key
from .earlier_decisions import import_evidence, why_not_same
from .helpers import (
    SHARED_DETAILS_KEY,
    event_time_for_review,
    stable_payload_sha256,
)
from .row_links import RowLinks
from .run_attribution import replaced_stopped_imports
from .schema import artifact_data_select_sql, artifact_row_data_json, list_tables

# WHY: evidence identity comes from the linked file or the stored path. An output position changes on reorder and older indexes lack it.
DOCUMENT_PATH_SQL = (
    "CASE WHEN file_record_id IS NULL THEN CASE WHEN json_valid(candidate_locator) "
    "THEN json_extract(candidate_locator, '$[1]') ELSE candidate_locator END END AS candidate_locator"
)
SUPERSEDED_TABLE = "superseded_row"
_TABLES = ("file_record", "indexed_document", "artifact", "event")
_Row = TypeVar("_Row", bound=Mapping[str, object] | sqlite3.Row)
_FILE_PATH = "COALESCE(f.normalized_path, '') AS linked_file"
_FILE_JOIN = "LEFT JOIN file_record f ON f.id = r.file_record_id"
# WHY: ids, citations and import times differ between two imports of one evidence row; every other column is compared.
_IMPORT_COLUMNS = frozenset({
    "id", "citation_id", "case_id", "evidence_source_id", "file_record_id", "artifact_id", "parent_id", "indexed_at",
    "data_json", "data_blob", "data_codec",
})


def has_superseded_rows(connection: sqlite3.Connection) -> bool:
    return connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (SUPERSEDED_TABLE,)
    ).fetchone() is not None


def whole_imports_sql(connection: sqlite3.Connection, case_id: str, table: str) -> tuple[str, list[object]]:
    """``(" AND …", parameters)`` that leave out the rows of stopped imports which a later whole import replaced."""
    if not {"evidence_source", "audit_event"} <= set(list_tables(connection)):
        return "", []
    replaced = replaced_stopped_imports(connection, case_id)[0]
    if not replaced:
        return "", []
    return f" AND COALESCE({table}.evidence_source_id, -1) NOT IN (SELECT value FROM json_each(?))", [json.dumps(replaced)]


class EvidenceImports:
    """The evidence that a case holds more than one import of (false when there is none), to count its records once."""

    def __init__(self, connection: sqlite3.Connection, case_id: str) -> None:
        imports: dict[str, list[int]] = {}
        self._stages: dict[int, str] = {}
        rows = (
            connection.execute(
                "SELECT id, original_path, staged_path FROM evidence_source WHERE case_id = ? AND original_path <> '' ORDER BY id", (case_id,)
            )
            if "evidence_source" in list_tables(connection)
            else ()
        )
        for source_id, path, stage in rows:
            imports.setdefault(str(path), []).append(int(source_id))
            self._stages[int(source_id)] = path_key(str(stage or "")).rstrip("/")
        self.first = {source_id: found[0] for found in imports.values() if len(found) > 1 for source_id in found}

    def __bool__(self) -> bool:
        return bool(self.first)

    def place(self, source_id: int | None, path: str) -> str:
        """Where ``path`` lies in the evidence: each output folder can hold its own extracted copy of an image."""
        key, stage = path_key(path), self._stages.get(source_id or 0, "")
        return key[len(stage) :] if stage and key.startswith(f"{stage}/") else key

    def artifact_place(self, row: sqlite3.Row, text: str) -> str:
        """The place of the file an artifact row (with ``linked_file``) was read from, by the path in its data."""
        # WHY: provenance: the file list of a run depends on its mode, so two imports of one record can name different file
        # records or none; the path the collector wrote stays the same.
        try:
            path = artifact_path(json.loads(text))
        except ValueError:
            path = ""
        return self.place(row["evidence_source_id"], path or str(row["linked_file"] or ""))

    def once(self, rows: Sequence[_Row], key: Callable[[_Row], tuple[object, ...]]) -> list[_Row]:
        """``rows`` with each record that several imports gave kept once, from the latest of them (records are the same
        when ``key`` is; what one import holds three times stays three times)."""
        seen: Counter[tuple[object, ...]] = Counter()
        latest: dict[tuple[object, ...], int] = {}
        records: list[tuple[int, tuple[object, ...]] | None] = []
        for row in rows:
            source_id = row["evidence_source_id"]
            if source_id not in self.first:
                records.append(None)
                continue
            held = key(row)
            seen[(source_id, held)] += 1
            record = (self.first[source_id], held, seen[(source_id, held)])
            latest[record] = max(source_id, latest.get(record, 0))
            records.append((source_id, record))
        return [row for row, item in zip(rows, records, strict=True) if item is None or latest[item[1]] == item[0]]


def artifact_path(data: object) -> str:
    """The evidence path in the stored data of an artifact row."""
    if not isinstance(data, Mapping):
        return ""
    path = data.get("path")
    for name in ("details", SHARED_DETAILS_KEY):
        details = data.get(name)
        path = path or (details.get("source_path") if isinstance(details, Mapping) else None)
    return str(path or "")


def record_superseded_rows(connection: sqlite3.Connection, case_id: str, current: int) -> int:
    """Record which rows of the case's earlier imports of the same evidence import ``current`` holds again; their number."""
    earlier = [
        int(row[0])
        for row in connection.execute(
            "SELECT id FROM evidence_source WHERE case_id = ? AND id < ? "
            "AND original_path = (SELECT original_path FROM evidence_source WHERE id = ?) ORDER BY id",
            (case_id, current, current),
        )
    ]
    if not earlier:
        return 0
    connection.execute(
        f"CREATE TABLE IF NOT EXISTS {SUPERSEDED_TABLE} (target_type TEXT NOT NULL, row_id INTEGER NOT NULL, "
        "PRIMARY KEY (target_type, row_id)) WITHOUT ROWID"
    )
    recorded = 0
    now = import_evidence(connection, case_id, current)
    for table in _TABLES:
        held: dict[str, list[int]] = {}
        for row_id, digest in _row_digests(connection, table, current):
            held.setdefault(digest, []).append(row_id)
        for source_id in earlier:
            used: Counter[str] = Counter()
            same: list[int] = []
            rest: set[int] = set()
            for row_id, digest in _row_digests(connection, table, source_id):
                if used[digest] < len(held.get(digest, ())):
                    used[digest] += 1
                    same.append(row_id)
                else:
                    rest.add(row_id)
            if rest and not why_not_same(import_evidence(connection, case_id, source_id), now):
                free = {row_id for digest, row_ids in held.items() for row_id in row_ids[used[digest] :]}
                same += _held_by_another(connection, table, source_id, rest, current, free)
            connection.executemany(
                f"INSERT OR IGNORE INTO {SUPERSEDED_TABLE} (target_type, row_id) VALUES (?, ?)",
                ((table, row_id) for row_id in same),
            )
            recorded += len(same)
    return recorded


# WHY: provenance: these values name the reader, or a place or digest in the output of a run; a new version changes them while the evidence row stays.
_READER_FIELDS = frozenset({
    "parser_version", "parser_manifest_hashes", "artifact_id", "indexed_row_sha256", "ioc_scanner_row_hash", "pointer", "source_row_hashes",
    "source_rows_head_hash", "manifest_hash", "manifest_sha256", "value_fold",
})
_GROUP_FIELDS = ("normalized_path", "artifact_type", "event_type", "source_type", "title", "target")
# WHY: record format: rows of one group state few different sets of fields; each set is one more comparison per row.
_FIELD_SETS_MAX = 32


def _held_by_another(
    connection: sqlite3.Connection, table: str, source_id: int, rows: Collection[int], current: int, free: Collection[int]
) -> list[int]:
    """The ``rows`` of an earlier import of which one ``free`` row of ``current`` each states every value."""
    waiting: dict[str, dict[tuple[str, ...], dict[str, deque[int]]]] = {}
    for row_id, group, values in _stated_rows(connection, table, source_id, rows):
        sets = waiting.setdefault(group, {})
        fields = tuple(sorted(values))
        if fields in sets or len(sets) < _FIELD_SETS_MAX:
            sets.setdefault(fields, {}).setdefault(stable_payload_sha256(values), deque()).append(row_id)
    found: list[int] = []
    for _row_id, group, values in _stated_rows(connection, table, current, free) if waiting else ():
        for fields, digests in sorted(waiting.get(group, {}).items(), key=lambda item: -len(item[0])):
            if all(field in values for field in fields):
                left = digests.get(stable_payload_sha256({field: values[field] for field in fields}))
                if left:
                    found.append(left.popleft())
                    break
    return found


def _stated_rows(
    connection: sqlite3.Connection, table: str, source_id: int, row_ids: Collection[int]
) -> Iterator[tuple[int, str, dict[str, object]]]:
    """``(row id, group, {field: value})`` of the ``row_ids`` without empty values and :data:`_READER_FIELDS`."""
    for stored, row in _row_values(connection, table, source_id):
        row_id = int(stored["row_id"])
        if row_id not in row_ids:
            continue
        if table == "event":
            # WHY: timestamp: versions before date-only import stored a recorded day as an instant.
            row["timestamp"] = event_time_for_review(stored)
        values: dict[str, object] = {}
        rules: list[object] = []
        _collect(row, "", values, rules)
        details = row["data"].get("details") if isinstance(row.get("data"), dict) else None
        if row.get("parser_name") == "rapidtriage-indicators" and isinstance(details, dict) and not details.get("source_path"):
            # WHY: provenance: an indicator without a source path was stored under the path of the run output, not of evidence.
            values.pop(".data.path", None)
        # WHY: evidence: a rule hit is a finding of its run; a row with other hits never stands for this one.
        values["rules"] = rules
        yield row_id, stable_payload_sha256([row.get(name) for name in _GROUP_FIELDS]), values


def _collect(value: object, path: str, values: dict[str, object], rules: list[object]) -> None:
    if isinstance(value, Mapping):
        parts = [(name, f"{path}.{name}", item) for name, item in value.items()]
    elif isinstance(value, list) and any(isinstance(item, Mapping) for item in value):
        parts = [("", f"{path}[{index}]", item) for index, item in enumerate(value)]
    else:
        if value not in (None, "", []):
            values[path] = value
        return
    for name, part, item in parts:
        if name == "matched_rules":
            rules.append(item)
        elif name not in _READER_FIELDS and not name.endswith("_manifest_hash"):
            _collect(item, part, values, rules)


def _row_digests(connection: sqlite3.Connection, table: str, source_id: int) -> Iterator[tuple[int, str]]:
    return ((int(row["row_id"]), stable_payload_sha256(values)) for row, values in _row_values(connection, table, source_id))


def _row_values(connection: sqlite3.Connection, table: str, source_id: int) -> Iterator[tuple[sqlite3.Row, dict[str, object]]]:
    """``(row, {column: value})`` of an import; an event row also has the times of its file, which are not among its values."""
    names = [str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")]
    columns = [f"r.{name}" for name in names if name not in _IMPORT_COLUMNS and not (table == "artifact" and name == "created_at")]
    if "candidate_locator" in names:
        columns[columns.index("r.candidate_locator")] = DOCUMENT_PATH_SQL
    join = ""
    if "file_record_id" in names:
        columns.append(_FILE_PATH)
        join = _FILE_JOIN
    unread = {"row_id", "data_json", "data_blob", "data_codec"}
    if table == "artifact":
        columns.append(artifact_data_select_sql(connection, "r"))
    elif table == "event":
        times = ("created_at", "modified_at", "accessed_at", "changed_at")
        columns.extend(f"f.{name}" for name in times)
        unread.update(times)
    rows = connection.execute(
        f"SELECT r.id AS row_id, {', '.join(columns)} FROM {table} r {join} WHERE r.evidence_source_id = ? ORDER BY r.id", (source_id,)
    )
    for row in rows:
        values = {name: row[name] for name in row.keys() if name not in unread}
        if table == "artifact":
            values["data"] = _artifact_data(artifact_row_data_json(row))
            named = artifact_path(values["data"])
        else:
            named = str(row["target"] or "") if table == "event" else ""
        # WHY: provenance: a run's mode decides which files its list holds, so the linked file record tells two rows apart only
        # when the row does not name its file itself, or names one whose text can stand for another (a lone surrogate).
        if named and "\\" not in values.get("linked_file", ""):
            values.pop("linked_file", None)
        yield row, values


def _artifact_data(text: str) -> object:
    """The stored artifact without its position in the output file, which moves when other rows come or go."""
    try:
        data = json.loads(text)
    except ValueError:
        return text
    locator = data.get("source_locator") if isinstance(data, dict) else None
    if isinstance(locator, dict):
        data["source_locator"] = {name: value for name, value in locator.items() if name != "row_index"}
    return data


def superseded_row_count(connection: sqlite3.Connection, case_id: str, kept: dict[str, set[int]]) -> int:
    """How many rows of the case the search leaves out; ``kept`` rows are shown."""
    if not has_superseded_rows(connection):
        return 0
    total = 0
    for table in _TABLES:
        total += connection.execute(
            f"SELECT COUNT(*) FROM {SUPERSEDED_TABLE} s JOIN {table} r ON r.id = s.row_id "
            "WHERE s.target_type = ? AND r.case_id = ? AND r.id NOT IN (SELECT value FROM json_each(?))",
            (table, case_id, json.dumps(sorted(kept.get(table, ())))),
        ).fetchone()[0]
    return total


def marked_rows(connection: sqlite3.Connection, case_id: str, links: RowLinks) -> dict[str, set[int]]:
    """``{table: row ids}`` that the verdicts of the case name now."""
    marks = connection.execute("SELECT target_type, target_id FROM review_mark WHERE case_id = ?", (case_id,))
    kept: dict[str, set[int]] = {}
    for table, target_id in ((str(row[0]), str(row[1])) for row in marks):
        current = links.current(table, target_id)
        if current.isdigit():
            kept.setdefault(table, set()).add(int(current))
    return kept


def left_out_rows(connection: sqlite3.Connection, case_id: str) -> dict[str, set[int]]:
    """``{table: row ids}`` that an export of the case leaves out: superseded, and neither judged nor cited by a row that it holds."""
    if not has_superseded_rows(connection):
        return {}
    kept = marked_rows(connection, case_id, RowLinks(connection))
    left: dict[str, set[int]] = {}
    for table in _TABLES:
        rows = connection.execute(
            f"SELECT s.row_id FROM {SUPERSEDED_TABLE} s JOIN {table} r ON r.id = s.row_id WHERE s.target_type = ? AND r.case_id = ?",
            (table, case_id),
        )
        left[table] = {int(row[0]) for row in rows} - kept.get(table, set())
    for table, column, cited in (("event", "artifact_id", "artifact"), ("event", "file_record_id", "file_record"), ("artifact", "file_record_id", "file_record")):
        left[cited] -= {
            int(row[1]) for row in connection.execute(f"SELECT id, {column} FROM {table} WHERE case_id = ? AND {column} IS NOT NULL", (case_id,))
            if row[0] not in left[table]
        }
    return left
