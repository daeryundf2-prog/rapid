"""Evidence rows that a later import of the same run holds under a new row id.

Review marks, their history, report items and case-memory notes name a case DB row by ``target_type`` +
``target_id``, and history and notes are append-only. When a resumed run imports changed outputs, the rows get
new ids. A link then says which row of the latest import is the evidence row a mark names; the mark stays as it is.

WHY: evidence: a link is made only between two imports of evidence proven the same (:mod:`.earlier_decisions`); the marks on
other rows stay on the earlier import and are listed for the examiner.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from typing import NamedTuple

from ..artifact_profiles import PROFILE_REF_KEY, _merge_shared
from ..evidence_text import json_text, stored_path
from .helpers import (
    SHARED_DETAILS_KEY,
    normalize_path_for_db,
    stable_payload_sha256,
)
from .row_fields import (
    DERIVED_BLOCKS,
    DERIVED_LABELS,
    DERIVED_VALUES,
    RECORD_NAMES,
    RECORD_NUMBERS,
)
from .row_templates import row_templates
from .schema import artifact_data_select_sql, artifact_row_data_json, has_table

ROW_LINK_TABLE = "proven_row_link"
ROW_LINK_TABLE_SQL = (
    f"CREATE TABLE IF NOT EXISTS {ROW_LINK_TABLE} (target_type TEXT NOT NULL, target_id TEXT NOT NULL, "
    "current_id TEXT NOT NULL, linked_at TEXT NOT NULL, PRIMARY KEY (target_type, target_id), UNIQUE (target_type, current_id))"
)
# WHY: provenance: versions before 2026-12-27 linked rows in this table without proof that the evidence is the same.
UNPROVEN_LINK_TABLE = "evidence_row_link"
_TARGET_TABLES = ("review_mark", "review_mark_history", "report_item", "case_memory_source")
ROW_TABLES = ("file_record", "indexed_document", "artifact", "event")
_INDICATOR_PARSER = "rapidtriage-indicators"


class RowLinks:
    """Lookups between the row id a mark names and the row id in the latest import."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self._linked = has_table(connection, ROW_LINK_TABLE)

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


class _ArtifactReader:
    """Reads artifact rows of two imports so that their values can be compared."""

    def __init__(self, connection: sqlite3.Connection, previous: int, current: int, *, proposing: bool) -> None:
        self._templates = row_templates(connection, (previous, current))
        self._folders = _moved_folders(connection, previous, current)
        self._proposing = proposing
        self.moved = bool(self._folders)

    def group(self, row: sqlite3.Row, data: Mapping[str, object]) -> _Group:
        path = self._without_folder(row, data.get("path"))
        return _output_name(data), str(row["artifact_type"]), str(path)

    def parts(self, row: sqlite3.Row, data: Mapping[str, object]) -> _Parts | None:
        """The ``details`` the import wrote of the row itself, and those all rows of its type share; ``None`` when the shared ones are not known."""
        own = data.get("details")
        own = own if isinstance(own, Mapping) else {}
        if PROFILE_REF_KEY not in data:
            return own, {}
        shared = self._templates.get((row["evidence_source_id"], _output_name(data), str(row["artifact_type"])))
        if shared is None and self._proposing:
            known = data.get(SHARED_DETAILS_KEY)
            shared = known if isinstance(known, Mapping) else {}
        return None if shared is None else (own, shared)

    def record(self, row: sqlite3.Row, data: Mapping[str, object], parts: _Parts) -> _Record:
        details: dict[str, object] = _merge_shared(parts[1], parts[0])  # type: ignore[assignment]
        details.pop("parser_version", None)
        values = self._without_folder(row, _evidence_values(details))
        return _Record(self.group(row, data), str(row["title"]), values)  # type: ignore[arg-type]

    def fields(self, row: sqlite3.Row, parts: _Parts, names: Iterable[str]) -> tuple[object, ...]:
        """The single values at ``names``, read without putting the whole row together; ``None`` for one that is not there."""
        return tuple(self._without_folder(row, _field(parts, name)) for name in names)

    def _without_folder(self, row: sqlite3.Row, value: object) -> object:
        # WHY: provenance: the files taken out of an image lie in the output folder, whose path changes when the folder is moved.
        return _without_folder(value, self._folders[row["evidence_source_id"]]) if self._folders else value


def _output_name(data: Mapping[str, object]) -> str:
    locator = data.get("source_locator")
    return str(locator.get("output_name") if isinstance(locator, Mapping) else None)


def _row_digest(data: Mapping[str, object]) -> str:
    """The digest of the whole row; empty for a row of which the import kept neither the shared values nor their digest."""
    if digest := data.get("indexed_row_sha256"):
        return str(digest)
    return "" if PROFILE_REF_KEY in data else stable_payload_sha256({key: value for key, value in data.items() if key != "source_locator"})


def _indicator_keys(row: sqlite3.Row) -> list[object]:
    details = json.loads(artifact_row_data_json(row)).get("details")
    raw = details.get("raw") if isinstance(details, Mapping) else None
    raw = raw if isinstance(raw, Mapping) else {}
    return [["indicator", row["artifact_type"], raw.get("type"), raw.get("value"), raw.get("rule_id")]]


def _file_keys(row: sqlite3.Row) -> list[object]:
    # WHY: with unchanged evidence a path names one file whatever a newer build reads about it.
    content = [row[name] for name in ("size_bytes", "modified_at", "hash_md5", "hash_sha1", "hash_sha256", "is_deleted", "source_offset")]
    return [[row["normalized_path"], content], [row["normalized_path"], row["is_deleted"], row["source_offset"]]]


def _linked_file_path(row: sqlite3.Row, shown: str) -> str:
    """``shown`` as the OS gave it: the plain text of a column can stand for two different names."""
    return stored_path(shown, str(row["file_key"])) if shown == row["file_path"] else shown


def _document_keys(row: sqlite3.Row) -> list[object]:
    named = [row["field_name"], row["title"], _linked_file_path(row, str(row["file_path"]))]
    return [[*named, row["body"]], named]


def _event_keys(row: sqlite3.Row) -> list[object]:
    named = _event_place(row)
    return [[*named, row["description"]], named]


def _event_place(row: sqlite3.Row) -> list[object]:
    return [*(row[name] for name in ("event_type", "timestamp", "timestamp_kind", "timezone", "source")), _linked_file_path(row, str(row["target"]))]


_KEYS: dict[str, Callable[[sqlite3.Row], list[object]]] = {
    "file_record": _file_keys, "indexed_document": _document_keys, "artifact": _indicator_keys, "event": _event_keys,
}


def _rows(
    connection: sqlite3.Connection, table: str, source_id: int, artifact_types: Collection[str] = (),
    *, titles: Collection[str] | None = None, ids: Collection[int] | None = None, indicators: bool = False,
) -> sqlite3.Cursor:
    """The rows of an import, or those of ``ids``; of artifacts those of ``artifact_types`` and ``titles``, and either the indicators or the others."""
    where, params = "r.evidence_source_id = ?", [source_id]
    columns = "r.*"
    join = ""
    if table == "artifact":
        columns = f"r.id, r.evidence_source_id, r.artifact_type, r.parser_name, r.title, {artifact_data_select_sql(connection, 'r')}"
        where += f" AND r.artifact_type IN ({', '.join('?' for _ in artifact_types)}) AND r.parser_name {'=' if indicators else '<>'} ?"
        params.extend([*sorted(artifact_types), _INDICATOR_PARSER])  # type: ignore[list-item]
        if titles is not None:
            where += " AND r.title IN (SELECT value FROM json_each(?))"
            params.append(json.dumps(sorted(titles)))  # type: ignore[arg-type]
    elif table in ("indexed_document", "event"):
        columns = "r.*, COALESCE(f.path, '') AS file_path, COALESCE(f.normalized_path, '') AS file_key"
        join = " LEFT JOIN file_record f ON f.id = r.file_record_id"
    if ids is not None:
        where += " AND r.id IN (SELECT value FROM json_each(?))"
        params.append(json.dumps([*ids]))  # type: ignore[arg-type]
    return connection.execute(f"SELECT {columns} FROM {table} r{join} WHERE {where} ORDER BY r.id", params)


def named_targets(connection: sqlite3.Connection, case_id: str) -> list[tuple[str, str]]:
    """Every ``(target_type, target_id)`` that a mark, report item or note of the case names."""
    names = " UNION ".join(f"SELECT target_type, target_id FROM {table} WHERE case_id = :case" for table in _TARGET_TABLES[:3])
    if has_table(connection, "case_memory_source"):
        names += " UNION SELECT s.target_type, s.target_id FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id WHERE e.case_id = :case"
    return [(str(row[0]), str(row[1])) for row in connection.execute(names, {"case": case_id})]


def link_marked_rows(
    connection: sqlite3.Connection, case_id: str, previous: int, current: int, *, linked_at: str, leave: Collection[tuple[str, str]] = (),
    also: Iterable[tuple[str, str]] = (),
) -> set[tuple[str, str]]:
    """Link every row of import ``previous`` that a mark, report item or note names to the same row of ``current``.

    Both imports were made from the same evidence. A row is followed when the same number of rows hold its identity in both imports (copies keep their order).
    ``also`` names more rows, ``leave`` rows that are not followed. Returns the targets that were linked.
    """
    links = RowLinks(connection)
    named: dict[str, dict[int, str]] = {}
    for target_type, target_id in {*named_targets(connection, case_id), *also}:
        if target_type in ROW_TABLES and target_id.isdigit() and (target_type, target_id) not in leave:
            row_id = int(links.current(target_type, target_id))
            if connection.execute(f"SELECT 1 FROM {target_type} WHERE id = ? AND evidence_source_id = ?", (row_id, previous)).fetchone():
                named.setdefault(target_type, {})[row_id] = target_id
    linked = set()
    records = follow_rows(connection, "artifact", {*named.get("artifact", ()), *_event_records(connection, named.get("event", ()))}, previous, current)
    for table, targets in named.items():
        found = records if table == "artifact" else follow_rows(connection, table, targets, previous, current, records=records)
        for row_id, target_id in targets.items():
            new_id = found.get(row_id)
            if new_id is None:
                continue
            connection.execute(ROW_LINK_TABLE_SQL)
            connection.execute(
                f"INSERT OR REPLACE INTO {ROW_LINK_TABLE} (target_type, target_id, current_id, linked_at) VALUES (?, ?, ?, ?)",
                (table, target_id, str(new_id), linked_at),
            )
            linked.add((table, target_id))
    return linked


def follow_rows(
    connection: sqlite3.Connection, table: str, targets: Collection[int], previous: int, current: int,
    *, proposing: bool = False, records: Mapping[int, int] | None = None,
) -> dict[int, int]:
    """``{row id in previous: row id in current}`` of the targets whose identity both imports hold equally often.

    An artifact row that a newer parser reads differently is followed too (:func:`_follow_artifacts`), and an event with the record it is made from.
    ``proposing``: the examiner looks at the rows before a mark goes along, so an event at the same time and place may be of another record.
    ``records`` is the answer for the records of the events, where it is known."""
    if not targets:
        return {}
    if table == "artifact":
        types = "SELECT artifact_type, parser_name = ?, id FROM artifact WHERE id IN (SELECT value FROM json_each(?))"
        rows = connection.execute(types, (_INDICATOR_PARSER, json.dumps([*targets]))).fetchall()
        types_of = [{str(row[0]) for row in rows if bool(row[1]) is indicators} for indicators in (False, True)]
        found = _follow_artifacts(connection, targets, previous, current, types_of[0], proposing=proposing) if types_of[0] else {}
        if types_of[1]:
            found.update(_follow_equal_rows(connection, table, targets, previous, current, types_of[1]))
    elif table == "event" and not proposing:
        if records is None:
            records = follow_rows(connection, "artifact", _event_records(connection, targets), previous, current)
        found = _follow_events(connection, targets, previous, current, records)
    else:
        found = _follow_equal_rows(connection, table, targets, previous, current)
    return {row_id: found[row_id] for row_id in sorted(found)}


def _follow_equal_rows(
    connection: sqlite3.Connection, table: str, targets: Collection[int], previous: int, current: int, indicator_types: Collection[str] = ()
) -> dict[int, int]:
    """The rows with an equal key of :data:`_KEYS`, the earlier keys first."""
    folders = _moved_folders(connection, previous, current)

    def rows(source_id: int, ids: Collection[int] | None = None) -> Iterator[tuple[int, list[str]]]:
        for row in _rows(connection, table, source_id, indicator_types, ids=ids, indicators=True):
            keys = [_without_folder(key, folders[source_id]) if folders else key for key in _KEYS[table](row)]
            yield int(row["id"]), [stable_payload_sha256([level, key]) for level, key in enumerate(keys)]

    marked = dict(rows(previous, targets))
    wanted = {digest for digests in marked.values() for digest in digests}
    after, before = ({digest: [] for digest in wanted} for _source in range(2))
    for source_id, held in ((current, after), (previous, before)):
        for row_id, digests in rows(source_id):
            for digest in digests:
                if digest in held:
                    held[digest].append(row_id)
    found = {}
    for row_id, digests in marked.items():
        for digest in digests:
            if after[digest] and len(before[digest]) == len(after[digest]):
                found[row_id] = after[digest][before[digest].index(row_id)]
                break
    return found


def _event_records(connection: sqlite3.Connection, events: Collection[int]) -> set[int]:
    """The artifact rows that events were made from."""
    rows = connection.execute("SELECT artifact_id FROM event WHERE artifact_id IS NOT NULL AND id IN (SELECT value FROM json_each(?))", (json.dumps([*events]),))
    return {int(row[0]) for row in rows}


def _follow_events(
    connection: sqlite3.Connection, targets: Collection[int], previous: int, current: int, records: Mapping[int, int]
) -> dict[int, int]:
    """Events at the same time and place that are made from the same record, or say the same where the import names no record.

    WHY: evidence: the text has words of the program and values of the record in one, so it cannot say whether a value changed."""
    folders = _moved_folders(connection, previous, current)

    def key(row: sqlite3.Row) -> str:
        source_id, record = row["evidence_source_id"], row["artifact_id"]
        if record is not None and source_id == previous:
            record = records.get(int(record), f"gone {record}")
        place = [*_event_place(row), record, row["description"] if record is None else ""]
        return stable_payload_sha256(_without_folder(place, folders[source_id]) if folders else place)

    marked = {int(row["id"]): key(row) for row in _rows(connection, "event", previous, ids=targets)}
    held: dict[int, dict[str, list[tuple[int, str]]]] = {}
    for source_id in (previous, current):
        held[source_id] = {wanted: [] for wanted in marked.values()}
        for row in _rows(connection, "event", source_id):
            if (wanted := key(row)) in held[source_id]:
                held[source_id][wanted].append((int(row["id"]), str(row["description"] or "")))
    found = {}
    for row_id, wanted in marked.items():
        old, new = held[previous][wanted], held[current][wanted]
        if len(old) == len(new) and (len(old) == 1 or [text for _id, text in old] == [text for _id, text in new]):
            found[row_id] = new[[one for one, _text in old].index(row_id)][0]
    return found


def _moved_folders(connection: sqlite3.Connection, previous: int, current: int) -> dict[int, tuple[str, ...]]:
    """The output folder of each import when it is not the same; empty when it is."""
    folders = {source_id: _folder_texts(connection, source_id) for source_id in (previous, current)}
    return folders if folders[previous] != folders[current] else {}


def _folder_texts(connection: sqlite3.Connection, source_id: int) -> tuple[str, ...]:
    """The folder that the paths of an import start with, as its rows write it."""
    row = connection.execute("SELECT staged_path FROM evidence_source WHERE id = ?", (source_id,)).fetchone() if has_table(connection, "evidence_source") else None
    folder = str(row[0] or "").rstrip("/\\") if row is not None else ""
    return (folder, folder.replace("\\", "/"), normalize_path_for_db(folder).rstrip("/")) if folder else ()


def _without_folder(value: object, texts: tuple[str, ...]) -> object:
    if isinstance(value, str):
        return next((value[len(text) :].replace("\\", "/") for text in texts if value.startswith(text) and value[len(text) : len(text) + 1] in ("/", "\\", "")), value)
    if isinstance(value, list):
        return [_without_folder(item, texts) for item in value] if texts else value
    return {key: _without_folder(item, texts) for key, item in value.items()} if texts and isinstance(value, Mapping) else value


_Group = tuple[str, str, str]
"""Output name, artifact type and path."""
_Parts = tuple[Mapping[str, object], Mapping[str, object]]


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


def _evidence_values(details: Mapping[str, object]) -> dict[str, object]:
    from ..review_carryover.comparison import _without_engine_provenance

    kept = _without_engine_provenance({"details": details})
    return {field: value for field, value in _leaves(kept["details"]) if not _is_empty(value)}  # type: ignore[index]


def _is_empty(value: object) -> bool:
    return value is None or value == "" or value == []


_PATH_MEMBER = re.compile(r'"path":\s*("(?:[^"\\]|\\.)*")')


def _written_paths(paths: Iterable[object]) -> set[str] | None:
    """``paths`` as the JSON text of a row writes them; ``None`` when a row has no text there."""
    known = set(paths)
    if not all(isinstance(path, str) and path != "None" for path in known):
        return None
    return {text for path in known for text in (json.dumps(path), json_text(path))}


_FEW_PATHS = 16


def _names_a_path(text: str, paths: AbstractSet[str]) -> bool:
    """Whether the JSON ``text`` of a row can be of one of ``paths``; the caller compares the path itself."""
    # WHY: evidence rows can be many: reading the JSON of every row takes most of the time, and few rows are of a file that is asked for.
    if len(paths) <= _FEW_PATHS:
        return any(path in text for path in paths)
    return not paths.isdisjoint(_PATH_MEMBER.findall(text))


def _agree(old: Mapping[str, object], new: Mapping[str, object]) -> bool:
    """Whether the new row records every value of the old one; a text the older parser could not decode says nothing."""
    return all(new.get(field) == value or _is_undecoded(value) for field, value in old.items())


def _is_undecoded(value: object) -> bool:
    return isinstance(value, str) and "\ufffd" in value


def _has_a_name(record: _Record) -> bool:
    """Whether the row records a name or number that says which record of its file it is."""
    path = record.group[2].replace("\\", "/").casefold()
    container = (path, path.rsplit("/", 1)[-1])
    return any(
        _is_name(field) and isinstance(value, (str, int, float)) and not isinstance(value, bool) and not _is_undecoded(value)
        and str(value).replace("\\", "/").casefold() not in container
        for field, value in record.values.items()
    )


def _is_name(field: str) -> bool:
    name = field.rsplit(".", 1)[-1]
    return name in RECORD_NAMES or name in RECORD_NUMBERS


_ABSENT = object()


def _field(parts: _Parts, field: str) -> object:
    """A single value of ``details`` by its field path; ``None`` for a list, a mapping or nothing."""
    names = field.split(".")
    for part in parts:
        value: object = part
        for name in names:
            if not isinstance(value, Mapping):
                return None
            value = value.get(name, _ABSENT)
            if value is _ABSENT:
                break
        else:
            return value if isinstance(value, (str, int, float)) else None
    return None


_LOOKUP_FIELDS = 6


class _Lookup:
    """Finds the wanted records that a row can be, by a few of their values in place of all.

    WHY: evidence rows can be many and hold hundreds of values each: putting every row together takes most of the time."""

    def __init__(self, records: Mapping[int, tuple[_Record, _Parts]], reader: _ArtifactReader, rows: Mapping[int, sqlite3.Row]) -> None:
        seen: dict[_Group, dict[str, set[object]]] = {}
        singles: dict[int, dict[str, object]] = {}
        for row_id, (record, parts) in records.items():
            held = {field: value for field, value in record.values.items() if isinstance(value, (str, int, float)) and not _is_undecoded(value)}
            found = reader.fields(rows[row_id], parts, held)
            singles[row_id] = {field: value for (field, value), one in zip(held.items(), found, strict=True) if one == value}
            for field, value in singles[row_id].items():
                seen.setdefault(record.group, {}).setdefault(field, set()).add(value)
        self._tables: dict[_Group, dict[tuple[str, ...], dict[tuple[int, ...], dict[tuple[object, ...], list[int]]]]] = {}
        self._keys: dict[int, tuple[object, ...]] = {}
        for row_id, (record, parts) in records.items():
            values = seen.get(record.group, {})
            # WHY: evidence rows can be many: the values that differ most between the wanted rows tell most other rows apart, too.
            best = sorted(singles[row_id], key=lambda field: (-len(values[field]), not _is_name(field), _field((parts[0], {}), field) is None, field))
            fields = tuple(best[:_LOOKUP_FIELDS])
            self._keys[row_id] = tuple(singles[row_id][field] for field in fields)
            every = self._tables.setdefault(record.group, {}).setdefault(fields, {}).setdefault((*range(len(fields)),), {})
            every.setdefault(self._keys[row_id], []).append(row_id)
        self.groups = self._tables.keys()

    def near(self, row: sqlite3.Row, group: _Group, parts: _Parts, reader: _ArtifactReader, *, older: bool) -> list[int]:
        """The wanted records whose values the row shares; an ``older`` row can lack some, or hold them undecoded."""
        found: list[int] = []
        for fields, by_places in self._tables[group].items():
            key = reader.fields(row, parts, fields)
            places = (*range(len(fields)),)
            if older:
                places = tuple(place for place in places if not _is_empty(key[place]) and not _is_undecoded(key[place]))
                if places not in by_places:
                    some = by_places[places] = {}
                    for row_ids in by_places[(*range(len(fields)),)].values():
                        for row_id in row_ids:
                            some.setdefault(tuple(self._keys[row_id][place] for place in places), []).append(row_id)
                key = tuple(key[place] for place in places)
            found += by_places[places].get(key, ())
        return found


class _Held:
    """What one import holds of the wanted records."""

    def __init__(self, wanted: Iterable[int]) -> None:
        self.rows: Counter[_Group] = Counter()
        self.last: dict[_Group, int] = {}
        self.unknown: set[_Group] = set()
        """Groups with a row whose shared values are not known, so that nobody can say how many rows hold a value."""
        self.equal: dict[int, list[tuple[int, str]]] = {row_id: [] for row_id in wanted}
        """The rows with the same values, each with its digest."""
        self.other: dict[int, dict[int, _Record]] = {row_id: {} for row_id in wanted}
        """Two rows at most that agree and have other values besides."""


_ROW_DIGEST = re.compile(r'"indexed_row_sha256":\s*"([0-9a-f]{64})"')


def _follow_artifacts(
    connection: sqlite3.Connection, targets: Collection[int], previous: int, current: int, types: Collection[str], *, proposing: bool
) -> dict[int, int]:
    """Artifact rows that hold the same evidence values in both imports, whatever parser version read them.

    Followed: a row that is the same as a whole; a row whose evidence values are equal, when both imports hold them equally often
    (copies keep their order); and a row with a name or record number whose values are all in one row only, which a newer
    parser read more from. A row about the file itself, the only one of its type for the file, may differ in the time of that file.
    What the program derives, counts or states about a row does not count (:mod:`.row_fields`). Of a row whose shared values are
    not known, only the digest of the whole row is compared: a value that changed in every row would not show."""
    reader = _ArtifactReader(connection, previous, current, proposing=proposing)
    marked = {int(row["id"]): row for row in _rows(connection, "artifact", previous, types, ids=targets)}
    found = _follow_same_digests(connection, marked, previous, current)
    records: dict[int, tuple[_Record, _Parts]] = {}
    for row_id, row in marked.items():
        data = json.loads(artifact_row_data_json(row)) if row_id not in found else {}
        if data and (parts := reader.parts(row, data)) is not None:
            records[row_id] = (reader.record(row, data, parts), parts)
    if not records:
        return found
    lookup = _Lookup(records, reader, marked)
    wanted = {row_id: record for row_id, (record, _parts) in records.items()}
    types = {group[1] for group in lookup.groups}
    # WHY: provenance: a path can name the folder of the run, so after a move the rows are not chosen by the text of it.
    paths = None if reader.moved else _written_paths(path for _output, _type, path in lookup.groups)

    def held(source_id: int, later: _Held | None = None) -> _Held:
        result = _Held(wanted)
        for row in _rows(connection, "artifact", source_id, types):
            text = artifact_row_data_json(row)
            if paths is not None and not _names_a_path(text, paths):
                continue
            data = json.loads(text)
            group = reader.group(row, data)
            if group not in lookup.groups:
                continue
            row_id = int(row["id"])
            result.rows[group] += 1
            result.last[group] = row_id
            parts = reader.parts(row, data)
            if parts is None:
                result.unknown.add(group)
                continue
            near = lookup.near(row, group, parts, reader, older=later is not None)
            record = reader.record(row, data, parts) if near else None
            for one in near:
                assert record is not None
                if record.values == wanted[one].values:
                    result.equal[one].append((row_id, _row_digest(data)))
                elif later is None:
                    if len(result.other[one]) < 2 and _agree(wanted[one].values, record.values):
                        result.other[one][row_id] = record
                elif len(result.other[one]) < 2 and any(_agree(record.values, new.values) for new in later.other[one].values()):
                    result.other[one][row_id] = record
        return result

    after = held(current)
    before = held(previous, after)
    only: dict[int, int] = {}
    for row_id, record in wanted.items():
        group = record.group
        if group in after.unknown or group in before.unknown:
            continue
        old, new = before.equal[row_id], after.equal[row_id]
        if new:
            if len(old) == len(new):
                found[row_id] = _pairs(old, new)[row_id]
        elif len(after.other[row_id]) == 1 and len(old) == 1 and not before.other[row_id] and _has_a_name(record):
            (found[row_id],) = after.other[row_id]
        if row_id not in found and before.rows[group] == after.rows[group] == 1:
            only[row_id] = after.last[group]
    for row in _rows(connection, "artifact", current, types, ids=only.values()).fetchall() if only else ():
        data = json.loads(artifact_row_data_json(row))
        parts = reader.parts(row, data)
        assert parts is not None
        new_record = reader.record(row, data, parts)
        for row_id, new_id in only.items():
            if new_id == row["id"] and _differs_in_file_time(connection, wanted[row_id], new_record, current):
                found[row_id] = new_id
    return found


def _pairs(old: list[tuple[int, str]], new: list[tuple[int, str]]) -> dict[int, int]:
    """Rows with equal values, paired in their order; those that are the same as a whole first."""
    left: dict[str, list[int]] = {}
    for row_id, digest in new:
        left.setdefault(digest, []).append(row_id)
    pairs = {row_id: left[digest].pop(0) for row_id, digest in old if digest and left.get(digest)}
    rest = iter(sorted(row_id for row_ids in left.values() for row_id in row_ids))
    return {row_id: pairs[row_id] if row_id in pairs else next(rest) for row_id, _digest in old}


def _follow_same_digests(connection: sqlite3.Connection, marked: Mapping[int, sqlite3.Row], previous: int, current: int) -> dict[int, int]:
    """The rows that are the same as a whole, which most are: this reads the values of almost no row."""
    wanted: dict[int, tuple[str, str]] = {}
    paths = []
    for row_id, row in marked.items():
        data = json.loads(artifact_row_data_json(row))
        paths.append(data.get("path"))
        if digest := _row_digest(data):
            wanted[row_id] = (_output_name(data), digest)
    written = _written_paths(paths)
    types, titles = ({str(marked[row_id][name]) for row_id in wanted} for name in ("artifact_type", "title"))

    def holders(source_id: int, keys: Collection[tuple[str, str]]) -> dict[tuple[str, str], list[int]]:
        held: dict[tuple[str, str], list[int]] = {}
        digests = {digest for _output, digest in keys}
        for row in _rows(connection, "artifact", source_id, types, titles=titles) if keys else ():
            text = artifact_row_data_json(row)
            named = _ROW_DIGEST.search(text)
            if named[1] not in digests if named else written is not None and not _names_a_path(text, written):
                continue
            data = json.loads(text)
            if (key := (_output_name(data), _row_digest(data))) in keys:
                held.setdefault(key, []).append(int(row["id"]))
        return held

    after = holders(current, {*wanted.values()})
    before = holders(previous, after.keys())
    return {
        row_id: after[key][before[key].index(row_id)]
        for row_id, key in wanted.items() if key in after and len(before[key]) == len(after[key])
    }


def _differs_in_file_time(connection: sqlite3.Connection, old: _Record, new: _Record, current: int) -> bool:
    """Whether the rows differ in the time of their file alone.

    WHY: provenance: versions before 2026-12-27 gave the time of the extracted copy, or that of a FAT volume as UTC."""
    file = connection.execute(
        "SELECT modified_at FROM file_record WHERE evidence_source_id = ? AND normalized_path = ?", (current, normalize_path_for_db(new.group[2]))
    ).fetchone()
    own = {field for field, value in new.values.items() if file is not None and value == file[0]}
    return bool(own) and old.title == new.title and _agree({field: value for field, value in old.values.items() if field not in own}, new.values)
