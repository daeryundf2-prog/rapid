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
from collections.abc import Callable, Collection, Hashable, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from functools import lru_cache
from typing import NamedTuple

from ..artifact_profiles import _merge_shared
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
from .row_templates import TemplateKey, row_templates
from .schema import artifact_data_select_sql, artifact_row_data_json, has_table

ROW_LINK_TABLE = "proven_row_link"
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


_Templates = Mapping[TemplateKey, Mapping[str, object]]


def _template(row: sqlite3.Row, data: Mapping[str, object], templates: _Templates) -> Mapping[str, object] | None:
    """What all rows of the type share; ``None`` when one of the two compared imports does not hold it."""
    output = (data.get("source_locator") or {}).get("output_name")  # type: ignore[attr-defined]
    return templates.get((row["evidence_source_id"], str(output), str(row["artifact_type"])))


def _artifact_details(data: Mapping[str, object], template: Mapping[str, object] | None) -> dict[str, object]:
    """The ``details`` of a row with the values its type shares. Without ``template`` these are only the ones the import wrote beside the row."""
    own = data.get("details")
    own = own if isinstance(own, Mapping) else {}
    if template is not None:
        details: dict[str, object] = _merge_shared(template, own)  # type: ignore[assignment]
    else:
        shared = data.get(SHARED_DETAILS_KEY)
        details = {**(shared if isinstance(shared, Mapping) else {}), **own}
    details.pop("parser_version", None)
    return details


def _artifact_keys(row: sqlite3.Row, templates: _Templates) -> list[object]:
    """Each key as a function: the later ones cost more and are seldom asked for."""
    data = json.loads(artifact_row_data_json(row))
    template = _template(row, data, templates)
    details = _artifact_details(data, template)
    if row["parser_name"] == _INDICATOR_PARSER:
        raw = details.get("raw") if isinstance(details.get("raw"), Mapping) else {}
        return [lambda: ["indicator", row["artifact_type"], raw.get("type"), raw.get("value"), raw.get("rule_id")]]
    from ..review_carryover.comparison import _without_engine_provenance

    locator = data.pop("source_locator", None)
    named = [(locator or {}).get("output_name"), row["artifact_type"], data.get("path"), row["title"]]
    return [
        lambda: [*named, data.get("indexed_row_sha256") or stable_payload_sha256(data)],
        lambda: [*named, _without_engine_provenance({"details": details})],
        # WHY: evidence: without the shared values only what the import wrote of the row itself can be compared.
        lambda: [*named, data.get("details") if template is None else _evidence_values(details)],
    ]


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
    named = [row[name] for name in ("event_type", "timestamp", "timestamp_kind", "timezone", "source")]
    named.append(_linked_file_path(row, str(row["target"])))
    return [[*named, row["description"]], named]


_KEYS: dict[str, Callable[[sqlite3.Row], list[object]]] = {"file_record": _file_keys, "indexed_document": _document_keys, "event": _event_keys}
_KEY_LEVELS = {"file_record": 2, "indexed_document": 2, "artifact": 3, "event": 2}


def _rows(
    connection: sqlite3.Connection, table: str, source_id: int, artifact_types: set[str],
    *, titles: Collection[str] | None = None, ids: Collection[int] | None = None,
) -> sqlite3.Cursor:
    """The rows of an import, or those of ``ids``; of artifacts those of ``artifact_types``, and of ``titles`` besides the indicators."""
    where, params = "r.evidence_source_id = ?", [source_id]
    columns = "r.*"
    join = ""
    if table == "artifact":
        columns = f"r.id, r.evidence_source_id, r.artifact_type, r.parser_name, r.title, {artifact_data_select_sql(connection, 'r')}"
        where += f" AND r.artifact_type IN ({', '.join('?' for _ in artifact_types)})"
        params.extend(sorted(artifact_types))  # type: ignore[arg-type]
        if titles is not None:
            where += " AND (r.parser_name = ? OR r.title IN (SELECT value FROM json_each(?)))"
            params.extend([_INDICATOR_PARSER, json.dumps(sorted(titles))])  # type: ignore[list-item]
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
) -> int:
    """Link every row of import ``previous`` that a mark, report item or note names to the same row of ``current``.

    Both imports were made from the same evidence. A row is followed when the same number of rows hold its identity in both imports (copies keep their order).
    ``also`` names more rows, ``leave`` rows that are not followed. Returns the number of links.
    """
    links = RowLinks(connection)
    named: dict[str, dict[int, str]] = {}
    for target_type, target_id in {*named_targets(connection, case_id), *also}:
        if target_type in ROW_TABLES and target_id.isdigit() and (target_type, target_id) not in leave:
            row_id = int(links.current(target_type, target_id))
            if connection.execute(f"SELECT 1 FROM {target_type} WHERE id = ? AND evidence_source_id = ?", (row_id, previous)).fetchone():
                named.setdefault(target_type, {})[row_id] = target_id
    linked = 0
    for table, targets in named.items():
        found = follow_rows(connection, table, targets, previous, current)
        for row_id, target_id in targets.items():
            new_id = found.get(row_id)
            if new_id is None:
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
    return linked


def follow_rows(
    connection: sqlite3.Connection, table: str, targets: Collection[int], previous: int, current: int, *, proposing: bool = False,
) -> dict[int, int]:
    """``{row id in previous: row id in current}`` of the targets whose identity both imports hold equally often.

    ``proposing``: the examiner looks at the rows before a mark goes along, so an event at the same time and place may say something else.

    An artifact row a newer parser reads differently is followed too (:func:`_follow_reread_rows`)."""
    artifact_types: set[str] = set()
    templates: _Templates = {}
    if table == "artifact":
        templates = row_templates(connection, previous, current)
        types = "SELECT DISTINCT artifact_type FROM artifact WHERE id IN (SELECT value FROM json_each(?))"
        artifact_types = {str(row[0]) for row in connection.execute(types, (json.dumps(list(targets)),))}

    folders = {source: _folder_texts(connection, source) for source in (previous, current)}
    moved = folders[previous] != folders[current]

    def digests_of(row: sqlite3.Row, levels: range) -> list[str]:
        # WHY: provenance: the files taken out of an image lie in the output folder, whose path changes when the folder is moved.
        texts = folders[row["evidence_source_id"]] if moved else ()
        keys = [*enumerate(_artifact_keys(row, templates) if table == "artifact" else _KEYS[table](row))][levels.start : levels.stop]
        return [stable_payload_sha256([level, _without_folder(key() if callable(key) else key, texts)]) for level, key in keys]

    marked: list[int] = []
    titles: set[str] = set()
    named: set[str | None] = set()
    digests: dict[int, list[str]] = {}
    for row in _rows(connection, table, previous, artifact_types, ids=targets):
        marked.append(int(row["id"]))
        digests[marked[-1]] = digests_of(row, range(1))
        if table == "artifact" and row["parser_name"] != _INDICATOR_PARSER:
            titles.add(row["title"])
            path = json.loads(artifact_row_data_json(row)).get("path")
            named.add(path if isinstance(path, str) else None)
    # WHY: provenance: a title or a path can name the folder of the run, so after a move the rows are not chosen by them.
    chosen = table == "artifact" and not moved
    paths = _written_paths(named) if chosen else None

    def holders(source_id: int, levels: range, wanted: Collection[str], names: Mapping[str, AbstractSet[object]] | None) -> dict[str, list[int]]:
        held: dict[str, list[int]] = {}
        for row in _rows(connection, table, source_id, artifact_types, titles=titles if chosen else None):
            if paths is not None and row["parser_name"] != _INDICATOR_PARSER and not _names_a_path(artifact_row_data_json(row), paths):
                continue
            if names and row["parser_name"] != _INDICATOR_PARSER and not _has_a_name(row, templates, names):
                continue
            for digest in digests_of(row, levels):
                if digest in wanted:
                    held.setdefault(digest, []).append(int(row["id"]))
        return held

    found: dict[int, int] = {}
    # WHY: evidence: most rows are the same in both imports; the other comparisons cost more and are made for the rest alone.
    for levels in (range(1), range(1, _KEY_LEVELS[table])):
        names = None
        if levels.start:
            left = _rows(connection, table, previous, artifact_types, ids=[row_id for row_id in marked if row_id not in found]).fetchall()
            digests = {int(row["id"]): digests_of(row, levels) for row in left}
            if table == "artifact":
                names = _names_of(left, templates)
        wanted = {digest for row_digests in digests.values() for digest in row_digests}
        after = holders(current, levels, wanted, names) if wanted else {}
        before = holders(previous, levels, after, names) if after else {}
        for row_id, row_digests in digests.items():
            for digest in row_digests:
                old, new = before.get(digest, []), after.get(digest, [])
                if new and len(old) == len(new):
                    found[row_id] = new[old.index(row_id)]
                    break
    if table == "event" and not proposing:
        found = {old: new for old, new in found.items() if _still_says(connection, old, new)}
    found = {row_id: found[row_id] for row_id in marked if row_id in found}
    if table == "artifact" and len(found) < len(marked):
        found.update(_follow_reread_rows(connection, [row_id for row_id in marked if row_id not in found], previous, current, artifact_types, templates))
    return found


def _still_says(connection: sqlite3.Connection, old: int, new: int) -> bool:
    """Whether the newer text of an event holds all of the older one.

    WHY: evidence: the text has words of the program and values of the record in one, so a text that is gone can be a changed value."""
    before, after = (str(connection.execute("SELECT description FROM event WHERE id = ?", (row_id,)).fetchone()[0] or "") for row_id in (old, new))
    return before in after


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


_TIME = re.compile(r"(^|_)(timestamp|time|date|at|filetime)(_utc|_100ns)?$")
# WHY: every row of the evidence file has to be read; above this number the marks are reported, not searched for.
REREAD_GROUP_ROWS_MAX = 200_000

_Group = tuple[str, str, str]


class _Record(NamedTuple):
    """What an artifact row records of the evidence, without what the program derives from it."""

    group: _Group
    title: str
    values: dict[str, object]
    whole: bool
    """Whether ``values`` holds what all rows of the type share, too."""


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


def _in_groups(row: sqlite3.Row, groups: Collection[_Group] | None, paths: AbstractSet[str] | None) -> tuple[_Group, dict[str, object]] | None:
    """The group and the data of an artifact row; ``None`` for a row outside ``groups``."""
    text = artifact_row_data_json(row)
    if paths is not None and not _names_a_path(text, paths):
        return None
    data = json.loads(text)
    output = (data.get("source_locator") or {}).get("output_name")
    group = (str(output), str(row["artifact_type"]), str(data.get("path")))
    return None if row["parser_name"] == _INDICATOR_PARSER or (groups is not None and group not in groups) else (group, data)


def _record(row: sqlite3.Row, templates: _Templates) -> _Record | None:
    """The record of an artifact row; ``None`` for an indicator."""
    found = _in_groups(row, None, None)
    if found is None:
        return None
    group, data = found
    template = _template(row, data, templates)
    return _Record(group, str(row["title"]), _evidence_values(_artifact_details(data, template)), template is not None)


def _agree(old: _Record, new: _Record) -> bool:
    """Whether every value the old row records is in the new one; one the older parser could not decode says nothing.

    A text may stand under a name that is new; a number there can mean something else. A value of a row that is not ``whole`` can be missing because all rows of its type share it."""
    texts: set[str] | None = None
    for field, value in old.values.items():
        other = new.values.get(field)
        if other == value or (isinstance(value, str) and "\ufffd" in value):
            continue
        if other is not None:
            return False
        if old.whole and new.whole:
            if texts is None:
                texts = {text for name, text in new.values.items() if name not in old.values and isinstance(text, str)}
            if not isinstance(value, str) or value.isdecimal() or value not in texts:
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


def _value_at(details: Mapping[str, object], field: str) -> object:
    value: object = details
    for name in field.split("."):
        value = value.get(name) if isinstance(value, Mapping) else None
    return value


def _names_of(rows: Iterable[sqlite3.Row], templates: _Templates) -> dict[str, set[object]] | None:
    """``{field: values}`` with one recorded name or number of every row; ``None`` when a row has none or is not whole."""
    found: dict[str, set[object]] = {}
    for row in rows:
        if row["parser_name"] == _INDICATOR_PARSER:
            continue
        data = json.loads(artifact_row_data_json(row))
        template = _template(row, data, templates)
        if template is None:
            return None
        details = _artifact_details(data, template)
        named = ((field, value) for field, value in _evidence_values(details).items() if _kind(field) == "name" and isinstance(value, (str, int)))
        field, value = next(((field, value) for field, value in named if _value_at(details, field) == value), ("", ""))
        if not field:
            return None
        found.setdefault(field, set()).add(value)
    return found


def _has_a_name(row: sqlite3.Row, templates: _Templates, names: Mapping[str, AbstractSet[object]]) -> bool:
    # WHY: evidence rows can be many: a row with another name has other values, and looking up one value is much faster than comparing all.
    data = json.loads(artifact_row_data_json(row))
    details = _artifact_details(data, _template(row, data, templates))
    return any(isinstance(value := _value_at(details, field), Hashable) and value in values for field, values in names.items())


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


def _has_other_name(details: Mapping[str, object], field: str, values: Collection[object]) -> bool:
    """Whether the row records a name or number in ``field`` that is none of ``values``."""
    if _kind(field) != "name":
        return False
    value = _value_at(details, field)
    return isinstance(value, (str, int)) and value != "" and value not in values and "\ufffd" not in str(value)


def _candidates(
    connection: sqlite3.Connection, source_id: int, artifact_types: set[str], wanted: Mapping[int, _Record], templates: _Templates,
    *, wanted_is_old: bool,
) -> tuple[dict[int, dict[int, _Record]], Counter[_Group]]:
    """The rows of an import that no value tells apart from each ``wanted`` record (two at most), and the rows of its group."""
    by_value: dict[_Group, dict[str, dict[object, list[int]]]] = {}
    for row_id, record in wanted.items():
        # WHY: a row of the evidence file that disagrees in this value is no candidate, so most rows need no comparison.
        field, value = next(iter([*_named(record, "name"), *_named(record, "time")]), ("", ""))
        by_value.setdefault(record.group, {}).setdefault(field, {}).setdefault(value, []).append(row_id)
    found: dict[int, dict[int, _Record]] = {row_id: {} for row_id in wanted}
    rows: Counter[_Group] = Counter()
    paths = _written_paths(path for _output, _type, path in by_value)
    for row in _rows(connection, "artifact", source_id, artifact_types):
        member = _in_groups(row, by_value, paths)
        if member is None:
            continue
        group, data = member
        rows[group] += 1
        template = _template(row, data, templates)
        details = _artifact_details(data, template)
        if all(_has_other_name(details, field, values) for field, values in by_value[group].items()):
            continue
        record = _Record(group, str(row["title"]), _evidence_values(details), template is not None)
        for field, values in by_value[record.group].items():
            value = record.values.get(field)
            undecoded = not wanted_is_old and isinstance(value, str) and "\ufffd" in value
            if _is_empty(value) or undecoded:
                near = [row_id for ids in values.values() for row_id in ids]
            else:
                near = values.get(value, []) if isinstance(value, Hashable) else []
            for row_id in near:
                old, new = (wanted[row_id], record) if wanted_is_old else (record, wanted[row_id])
                if len(found[row_id]) < 2 and _agree(old, new):
                    found[row_id][int(row["id"])] = record
    return found, rows


def _follow_reread_rows(
    connection: sqlite3.Connection, targets: Collection[int], previous: int, current: int, artifact_types: set[str], templates: _Templates
) -> dict[int, int]:
    """Artifact rows whose recorded values a newer parser version reads differently, on unchanged evidence.

    Followed: a row and the only row of the same output, type and path that holds every evidence value it records, when they
    share a name or a record number, and a time if both record times. A row about the file itself, which records no name, is
    followed when it is the only one of its type for the file in both imports.
    May differ: values only the newer parser records, values the older parser could not decode, what the program derives,
    counts or states about the row (:mod:`.row_fields`), and in a row about the file itself the time of that file.
    Not followed: a row with another corrected evidence value, a row with a second candidate on either side, and a row of
    a file with more than ``REREAD_GROUP_ROWS_MAX`` rows. The position of a row in its file never decides."""
    wanted = {
        int(row["id"]): record
        for row in _rows(connection, "artifact", previous, artifact_types, ids=targets)
        if (record := _record(row, templates)) is not None
    }
    after, rows_after = _candidates(connection, current, artifact_types, wanted, templates, wanted_is_old=True)
    single = {row_id: next(iter(rows.items())) for row_id, rows in after.items() if len(rows) == 1}
    before, rows_before = _candidates(connection, previous, artifact_types, dict(single.values()), templates, wanted_is_old=False)
    found: dict[int, int] = {}
    for row_id, (other, record) in single.items():
        rows = max(rows_after[record.group], rows_before[record.group])
        if rows <= REREAD_GROUP_ROWS_MAX and list(before[other]) == [row_id]:
            if _same_record(wanted[row_id], record, only_rows=rows == 1):
                found[row_id] = other
    rest = {record.group: row_id for row_id, record in wanted.items() if row_id not in found}
    return {**found, **_follow_rows_with_file_times(connection, rest, previous, current, artifact_types, templates)}


def _follow_rows_with_file_times(
    connection: sqlite3.Connection, groups: Mapping[_Group, int], previous: int, current: int, artifact_types: set[str], templates: _Templates,
) -> dict[int, int]:
    """Rows that are the only one of their type for a file in both imports and differ in the time of that file alone.

    WHY: provenance: versions before 2026-12-27 gave the time of the extracted copy, or that of a FAT volume as UTC."""
    if not groups:
        return {}

    paths = _written_paths(path for _output, _type, path in groups)

    def only_rows(source_id: int) -> dict[_Group, tuple[int, _Record]]:
        only: dict[_Group, sqlite3.Row | None] = {}
        for row in _rows(connection, "artifact", source_id, artifact_types):
            if (member := _in_groups(row, groups, paths)) is not None:
                only[member[0]] = None if member[0] in only else row
        return {group: (int(row["id"]), record) for group, row in only.items() if row is not None and (record := _record(row, templates)) is not None}

    before, after = only_rows(previous), only_rows(current)
    file_time = "SELECT modified_at FROM file_record WHERE evidence_source_id = ? AND normalized_path = ?"
    found: dict[int, int] = {}
    for group, row_id in groups.items():
        old, new = before.get(group), after.get(group)
        if old is None or new is None or old[1].title != new[1].title:
            continue
        file = connection.execute(file_time, (current, normalize_path_for_db(group[2]))).fetchone()
        own = {field for field, value in new[1].values.items() if file is not None and value and value == file[0]}
        if own and _agree(old[1]._replace(values={field: value for field, value in old[1].values.items() if field not in own}), new[1]):
            found[row_id] = new[0]
    return found
