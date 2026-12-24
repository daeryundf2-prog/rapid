"""Rows of earlier imports that a later import of the same evidence into the same case holds again, value for value.

A resumed run whose outputs changed (rules, mode, program version) is imported next to its earlier import. Only a
row whose every stored value is the same in the later import is recorded here, one for one, and the case search
leaves it out. A row that differs in anything stays: shown twice is better than not shown. Nothing is deleted.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Iterator

from .helpers import stable_payload_sha256
from .schema import artifact_data_select_sql, artifact_row_data_json

SUPERSEDED_TABLE = "superseded_row"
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
