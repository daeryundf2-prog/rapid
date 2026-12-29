"""Rows of earlier imports that a later import of the same evidence into the same case holds again, value for value.

A resumed run whose outputs changed (rules, mode, program version) is imported next to its earlier import. Only a
row whose every stored value is the same in the later import is recorded here, one for one, and the case search
leaves it out; which file record it is linked to does not count when it names its file itself. A row that differs in
anything else stays: shown twice is better than not shown. Nothing is deleted.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import TypeVar

from ..evidence_text import path_key
from .helpers import SHARED_DETAILS_KEY, stable_payload_sha256
from .run_attribution import replaced_stopped_imports
from .schema import artifact_data_select_sql, artifact_row_data_json, list_tables

# WHY: evidence identity comes from the linked file or the stored path. An output position changes on reorder and older indexes lack it.
DOCUMENT_PATH_SQL = (
    "CASE WHEN file_record_id IS NULL THEN CASE WHEN json_valid(candidate_locator) "
    "THEN json_extract(candidate_locator, '$[1]') ELSE candidate_locator END END AS candidate_locator"
)
SUPERSEDED_TABLE = "superseded_row"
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
    for table in ("file_record", "indexed_document", "artifact", "event"):
        held = Counter(digest for _row_id, digest in _row_digests(connection, table, current))
        for source_id in earlier:
            left = held.copy()
            same: list[int] = []
            for row_id, digest in _row_digests(connection, table, source_id):
                if left[digest] > 0:
                    left[digest] -= 1
                    same.append(row_id)
            connection.executemany(
                f"INSERT OR IGNORE INTO {SUPERSEDED_TABLE} (target_type, row_id) VALUES (?, ?)",
                ((table, row_id) for row_id in same),
            )
            recorded += len(same)
    return recorded


def _row_digests(connection: sqlite3.Connection, table: str, source_id: int) -> Iterator[tuple[int, str]]:
    names = [str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")]
    columns = [f"r.{name}" for name in names if name not in _IMPORT_COLUMNS and not (table == "artifact" and name == "created_at")]
    if "candidate_locator" in names:
        columns[columns.index("r.candidate_locator")] = DOCUMENT_PATH_SQL
    join = ""
    if "file_record_id" in names:
        columns.append(_FILE_PATH)
        join = _FILE_JOIN
    if table == "artifact":
        columns.append(artifact_data_select_sql(connection, "r"))
    rows = connection.execute(
        f"SELECT r.id AS row_id, {', '.join(columns)} FROM {table} r {join} WHERE r.evidence_source_id = ? ORDER BY r.id", (source_id,)
    )
    for row in rows:
        values = {name: row[name] for name in row.keys() if name not in {"row_id", "data_json", "data_blob", "data_codec"}}
        if table == "artifact":
            values["data"] = _artifact_data(artifact_row_data_json(row))
            named = artifact_path(values["data"])
        else:
            named = str(row["target"] or "") if table == "event" else ""
        # WHY: provenance: a run's mode decides which files its list holds, so the linked file record tells two rows apart only
        # when the row does not name its file itself, or names one whose text can stand for another (a lone surrogate).
        if named and "\\" not in values.get("linked_file", ""):
            values.pop("linked_file", None)
        yield int(row["row_id"]), stable_payload_sha256(values)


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
    for table in ("file_record", "indexed_document", "artifact", "event"):
        total += connection.execute(
            f"SELECT COUNT(*) FROM {SUPERSEDED_TABLE} s JOIN {table} r ON r.id = s.row_id "
            "WHERE s.target_type = ? AND r.case_id = ? AND r.id NOT IN (SELECT value FROM json_each(?))",
            (table, case_id, json.dumps(sorted(kept.get(table, ())))),
        ).fetchone()[0]
    return total
