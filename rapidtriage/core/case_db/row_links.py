"""Evidence rows that a later import of the same run holds under a new row id.

Review marks, their history, report items and case-memory notes name a case DB row by ``target_type`` +
``target_id``, and history and notes are append-only. When a resumed run imports changed outputs, the rows get
new ids. A link then says which row of the latest import is the evidence row a mark names; the mark stays as it is.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from typing import NamedTuple

from ..evidence_text import stored_path
from .helpers import SHARED_DETAILS_KEY, stable_payload_sha256
from .schema import artifact_data_select_sql, artifact_row_data_json

ROW_LINK_TABLE = "evidence_row_link"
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


def _artifact_details(data: Mapping[str, object]) -> dict[str, object]:
    shared, own = data.get(SHARED_DETAILS_KEY), data.get("details")
    details = {**(shared if isinstance(shared, Mapping) else {}), **(own if isinstance(own, Mapping) else {})}
    details.pop("parser_version", None)
    return details


def _artifact_keys(row: sqlite3.Row, *, same_evidence: bool) -> list[object]:
    data = json.loads(artifact_row_data_json(row))
    details = _artifact_details(data)
    if row["parser_name"] == _INDICATOR_PARSER:
        raw = details.get("raw") if isinstance(details.get("raw"), Mapping) else {}
        return [["indicator", row["artifact_type"], raw.get("type"), raw.get("value"), raw.get("rule_id")]]
    from ..review_carryover.comparison import _without_engine_provenance

    locator = data.pop("source_locator", None)
    named = [(locator or {}).get("output_name"), row["artifact_type"], data.get("path"), row["title"]]
    whole_row = data.get("indexed_row_sha256") or stable_payload_sha256(data)
    keys: list[object] = [[*named, whole_row], [*named, _without_engine_provenance({"details": details})]]
    # WHY: imports of older versions stored only the varying evidence values of a row, not those its type shares.
    return [*keys, [*named, data.get("details")]] if same_evidence else keys


def _file_keys(row: sqlite3.Row, *, same_evidence: bool) -> list[object]:
    # WHY: with unchanged evidence a path names one file whatever a newer build reads about it; with changed
    # evidence the verdict belongs to the file content, which size, times and digests tell apart.
    content = [row[name] for name in ("size_bytes", "modified_at", "hash_md5", "hash_sha1", "hash_sha256", "is_deleted", "source_offset")]
    keys: list[object] = [[row["normalized_path"], content]]
    return [*keys, [row["normalized_path"], row["is_deleted"], row["source_offset"]]] if same_evidence else keys


def _linked_file_path(row: sqlite3.Row, shown: str) -> str:
    """``shown`` as the OS gave it: the plain text of a column can stand for two different names."""
    return stored_path(shown, str(row["file_key"])) if shown == row["file_path"] else shown


def _document_keys(row: sqlite3.Row, *, same_evidence: bool) -> list[object]:
    named = [row["field_name"], row["title"], _linked_file_path(row, str(row["file_path"]))]
    keys: list[object] = [[*named, row["body"]]]
    return [*keys, named] if same_evidence else keys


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
    connection: sqlite3.Connection, case_id: str, previous: int, current: int, *, same_evidence: bool, linked_at: str,
) -> dict[str, object]:
    """Link every row of import ``previous`` that a mark, report item or note names to the same row of ``current``.

    A row is followed when the same number of rows hold its identity in both imports (copies keep their order).
    Returns ``{"linked": n, "not_linked": [{target_type, target_id, reason}]}``.
    """
    names = " UNION ".join(f"SELECT target_type, target_id FROM {table} WHERE case_id = :case" for table in _TARGET_TABLES[:3])
    if _has_table(connection, "case_memory_source"):
        names += " UNION SELECT s.target_type, s.target_id FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id WHERE e.case_id = :case"
    links = RowLinks(connection)
    named: dict[str, dict[int, str]] = {}
    for target_type, target_id in connection.execute(names, {"case": case_id}).fetchall():
        if target_type in _ROW_TABLES and str(target_id).isdigit():
            row_id = int(links.current(target_type, str(target_id)))
            if connection.execute(f"SELECT 1 FROM {target_type} WHERE id = ? AND evidence_source_id = ?", (row_id, previous)).fetchone():
                named.setdefault(target_type, {})[row_id] = str(target_id)
    linked = 0
    not_linked: list[dict[str, object]] = []
    for table, targets in named.items():
        found = follow_rows(connection, table, targets, previous, current, same_evidence=same_evidence)
        for row_id, target_id in targets.items():
            new_id = found.get(row_id)
            if new_id is None:
                not_linked.append({"target_type": table, "target_id": target_id, "reason": "the new outputs hold no single row with this evidence"})
                continue
            connection.execute(
                f"CREATE TABLE IF NOT EXISTS {ROW_LINK_TABLE} (target_type TEXT NOT NULL, target_id TEXT NOT NULL, "
                "current_id TEXT NOT NULL, linked_at TEXT NOT NULL, PRIMARY KEY (target_type, target_id), UNIQUE (target_type, current_id))"
            )
            connection.execute(
                f"INSERT OR REPLACE INTO {ROW_LINK_TABLE} (target_type, target_id, current_id, linked_at) VALUES (?, ?, ?, ?)",
                (table, target_id, str(new_id), linked_at),
            )
            linked += 1
    return {"linked": linked, "not_linked": not_linked}


def follow_rows(
    connection: sqlite3.Connection, table: str, targets: Collection[int], previous: int, current: int, *, same_evidence: bool,
) -> dict[int, int]:
    """``{row id in previous: row id in current}`` of the targets whose identity both imports hold equally often.

    With ``same_evidence``, an artifact row a newer parser reads differently is followed too (:func:`_follow_reread_rows`)."""
    keys_of = _KEYS[table]
    artifact_types: set[str] = set()
    if table == "artifact":
        marks = ", ".join("?" for _ in targets)
        artifact_types = {str(row[0]) for row in connection.execute(f"SELECT DISTINCT artifact_type FROM artifact WHERE id IN ({marks})", list(targets))}

    def grouped(source_id: int, wanted: set[str] | None) -> tuple[dict[str, list[int]], dict[int, list[str]]]:
        groups: dict[str, list[int]] = {}
        digests: dict[int, list[str]] = {}
        for row in _rows(connection, table, source_id, artifact_types):
            row_digests = [stable_payload_sha256([level, key]) for level, key in enumerate(keys_of(row, same_evidence=same_evidence))]
            if int(row["id"]) in targets:
                digests[int(row["id"])] = row_digests
            for digest in row_digests:
                if wanted is None or digest in wanted:
                    groups.setdefault(digest, []).append(int(row["id"]))
        return groups, digests

    before, digests = grouped(previous, None)
    after, _ = grouped(current, {digest for row_digests in digests.values() for digest in row_digests})
    found: dict[int, int] = {}
    for row_id, row_digests in digests.items():
        for digest in row_digests:
            old, new = before[digest], after.get(digest, [])
            if new and len(old) == len(new):
                found[row_id] = new[old.index(row_id)]
                break
    if table == "artifact" and same_evidence and len(found) < len(digests):
        rest = {row_id for row_id in digests if row_id not in found}
        found.update(_follow_reread_rows(connection, rest, previous, current, artifact_types))
    return found


class _Reread(NamedTuple):
    """The artifact rows of one import that lie in the groups looked at, in import order."""

    keys: dict[int, list[str]]
    values: dict[int, dict[str, str]]
    groups: dict[tuple[str, ...], list[int]]

    def held(self, group: tuple[str, ...]) -> Counter[tuple[str, str]]:
        """How many rows of ``group`` hold each value."""
        return Counter(item for row_id in self.groups.get(group, ()) for item in self.values[row_id].items())


def _values(value: object, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield from _values(item, f"{path}.{key}")
    else:
        yield path, json.dumps(value, ensure_ascii=False, sort_keys=True)


def _follow_reread_rows(
    connection: sqlite3.Connection, targets: Collection[int], previous: int, current: int, artifact_types: set[str]
) -> dict[int, int]:
    """Artifact rows whose recorded values another parser version changed, followed on unchanged evidence.

    Within one output, type and path the rows no exact key follows must be equally many in both imports. A row is then
    followed to the one at its place, if the two hold a value no other row of the group holds, no other row shares as
    many of those, and most of the fields both have are equal."""
    groups: set[tuple[str, ...]] = set()

    def read(source_id: int, *, only: Collection[int] | None = None) -> _Reread:
        found = _Reread({}, {}, {})
        for row in _rows(connection, "artifact", source_id, artifact_types):
            row_id = int(row["id"])
            if row["parser_name"] == _INDICATOR_PARSER or (only is not None and row_id not in only):
                continue
            data = json.loads(artifact_row_data_json(row))
            output = (data.get("source_locator") or {}).get("output_name")
            group = (str(output), str(row["artifact_type"]), str(data.get("path")))
            if only is not None:
                groups.add(group)
            elif group in groups:
                keys = _artifact_keys(row, same_evidence=True)
                found.keys[row_id] = [stable_payload_sha256([level, key]) for level, key in enumerate(keys)]
                found.values[row_id] = {**dict(_values(_artifact_details(data))), "title": str(row["title"])}
                found.groups.setdefault(group, []).append(row_id)
        return found

    read(previous, only=targets)
    before, after = read(previous), read(current)
    found: dict[int, int] = {}
    for group, rows in before.groups.items():
        exact = _exact_pairs(rows, after.groups.get(group, []), before.keys, after.keys)
        taken = set(exact.values())
        old = [row_id for row_id in rows if row_id not in exact]
        new = [row_id for row_id in after.groups.get(group, []) if row_id not in taken]
        if len(old) != len(new):
            continue
        # WHY: a value many rows of the evidence file share (a user, a channel) does not say which of them a row is.
        held_before, held_after = before.held(group), after.held(group)
        holder = {
            item: row_id for row_id in new for item in after.values[row_id].items() if held_after[item] == held_before[item] == 1
        }
        for place, row_id in enumerate(old):
            if row_id not in targets:
                continue
            mine, theirs = before.values[row_id], after.values[new[place]]
            named = Counter(holder[item] for item in mine.items() if item in holder).most_common(2)
            both = mine.keys() & theirs.keys()
            equal = sum(mine[field] == theirs[field] for field in both)
            if named and named[0][0] == new[place] and (len(named) == 1 or named[1][1] < named[0][1]) and equal * 2 > len(both):
                found[row_id] = new[place]
    return found


def _exact_pairs(
    old: Sequence[int], new: Sequence[int], old_keys: Mapping[int, list[str]], new_keys: Mapping[int, list[str]]
) -> dict[int, int]:
    """The rows of one group that an exact key follows, whether a mark names them or not."""

    def by_key(rows: Sequence[int], keys: Mapping[int, list[str]]) -> dict[str, list[int]]:
        found: dict[str, list[int]] = {}
        for row_id in rows:
            for key in keys[row_id]:
                found.setdefault(key, []).append(row_id)
        return found

    before, after = by_key(old, old_keys), by_key(new, new_keys)
    pairs: dict[int, int] = {}
    for row_id in old:
        for key in old_keys[row_id]:
            if len(before[key]) == len(after.get(key, ())):
                pairs[row_id] = after[key][before[key].index(row_id)]
                break
    return pairs
