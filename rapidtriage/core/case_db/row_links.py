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
from functools import lru_cache
from typing import NamedTuple

from ..evidence_text import stored_path
from ..filetime import event_timestamp_utc_ticks, is_date_only
from .helpers import (
    SHARED_DETAILS_KEY,
    event_time_for_review,
    normalize_path_for_db,
    stable_payload_sha256,
)
from .row_fields import (
    DERIVED_BLOCKS,
    DERIVED_LABELS,
    DERIVED_VALUES,
    FILE_ROW_TYPES,
    RECORD_NAMES,
    RECORD_NUMBERS,
)
from .schema import artifact_data_select_sql, artifact_row_data_json

ROW_LINK_TABLE = "proven_row_link"
# WHY: provenance: versions before 2026-12-27 linked rows in this table without proof that the evidence is the same.
UNPROVEN_LINK_TABLE = "evidence_row_link"
_TARGET_TABLES = ("review_mark", "review_mark_history", "report_item", "case_memory_source")
ROW_TABLES = ("file_record", "indexed_document", "artifact", "event")
_INDICATOR_PARSER = "rapidtriage-indicators"


def has_table(connection: sqlite3.Connection, name: str) -> bool:
    return connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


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


def _artifact_details(data: Mapping[str, object]) -> dict[str, object]:
    shared, own = data.get(SHARED_DETAILS_KEY), data.get("details")
    details = {**(shared if isinstance(shared, Mapping) else {}), **(own if isinstance(own, Mapping) else {})}
    details.pop("parser_version", None)
    return details


def _artifact_keys(row: sqlite3.Row) -> list[object]:
    data = json.loads(artifact_row_data_json(row))
    details = _artifact_details(data)
    if row["parser_name"] == _INDICATOR_PARSER:
        raw = details.get("raw") if isinstance(details.get("raw"), Mapping) else {}
        return [["indicator", row["artifact_type"], raw.get("type"), raw.get("value"), raw.get("rule_id")]]
    from ..review_carryover.comparison import _without_engine_provenance

    locator = data.pop("source_locator", None)
    named = [(locator or {}).get("output_name"), row["artifact_type"], data.get("path"), row["title"]]
    whole_row = data.get("indexed_row_sha256") or stable_payload_sha256(data)
    # WHY: imports of older versions stored only the varying evidence values of a row, not those its type shares.
    keys = [[*named, whole_row], [*named, _without_engine_provenance({"details": details})], [*named, data.get("details")]]
    hashes = details.get("source_hashes")
    digest = hashes.get("sha256") if isinstance(hashes, Mapping) else None
    if data.get("path") and isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest):
        source = [named[0], data["path"], digest]
        raw = details.get("raw")
        if row["parser_name"] == "mobile-export" and isinstance(raw, Mapping) and raw:
            # WHY: evidence: the same source cells can yield a corrected actor, clock or record type after a parser change.
            cells = [*source, "mobile-export", stable_payload_sha256(raw)]
            # WHY: a reader that finds more evidence rows in the same file moves the numbers of those after them.
            keys += [[*cells, details.get("source_index")], cells]
        elif row["artifact_type"] == "email-message" and str(data["path"]).lower().endswith((".eml", ".emlx")):
            keys.append([*source, "email-message", details.get("message_id")])
    return keys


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


_MESSAGE_CLOCK = re.compile(r"(artifact-(?:.+-)?(?:message|mail))-(?:recorded-message-time|recorded|event|sent|received|delivered)")


def _event_keys(row: sqlite3.Row) -> list[object]:
    recorded = event_time_for_review(row)
    named = [row["event_type"], recorded, row["timestamp_kind"], row["timezone"], row["source"]]
    named.append(_linked_file_path(row, str(row["target"])))
    # WHY: timestamp: a newer reader can add the 100 ns digit that an older one dropped; the event is the same to the microsecond.
    ticks = None if is_date_only(recorded) else event_timestamp_utc_ticks(recorded)[0]
    to_the_microsecond = [*named[:1], recorded if ticks is None else ticks // 10, *named[2:]]
    keys = [[*named, row["description"]], named, [*to_the_microsecond, row["description"]], to_the_microsecond]
    if message := _MESSAGE_CLOCK.fullmatch(str(row["event_type"])):
        # WHY: evidence: a newer reader can say that the recorded time of a message is that of sending; message and time are the same.
        keys.append([message[1], to_the_microsecond[1], *named[3:], row["description"]])
    return keys


_KEYS: dict[str, Callable[[sqlite3.Row], list[object]]] = {
    "file_record": _file_keys, "indexed_document": _document_keys, "artifact": _artifact_keys, "event": _event_keys,
}


def _rows(connection: sqlite3.Connection, table: str, source_id: int, artifact_types: set[str]) -> Iterator[sqlite3.Row]:
    where, params = "r.evidence_source_id = ?", [source_id]
    columns = "r.*"
    join = ""
    if table == "artifact":
        columns = f"r.id, r.evidence_source_id, r.artifact_type, r.parser_name, r.title, {artifact_data_select_sql(connection, 'r')}"
        where += f" AND r.artifact_type IN ({', '.join('?' for _ in artifact_types)})"
        params.extend(sorted(artifact_types))  # type: ignore[arg-type]
    elif table in ("indexed_document", "event"):
        columns = "r.*, COALESCE(f.path, '') AS file_path, COALESCE(f.normalized_path, '') AS file_key"
        if table == "event":
            columns += ", f.created_at, f.modified_at, f.accessed_at, f.changed_at"
        join = " LEFT JOIN file_record f ON f.id = r.file_record_id"
    return connection.execute(f"SELECT {columns} FROM {table} r{join} WHERE {where} ORDER BY r.id", params)


def named_targets(connection: sqlite3.Connection, case_id: str) -> list[tuple[str, str]]:
    """Every ``(target_type, target_id)`` that a mark, report item or note of the case names."""
    names = " UNION ".join(f"SELECT target_type, target_id FROM {table} WHERE case_id = :case" for table in _TARGET_TABLES[:3])
    if has_table(connection, "case_memory_source"):
        names += " UNION SELECT s.target_type, s.target_id FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id WHERE e.case_id = :case"
    return [(str(row[0]), str(row[1])) for row in connection.execute(names, {"case": case_id})]


def link_marked_rows(
    connection: sqlite3.Connection, case_id: str, previous: int, current: int, *, linked_at: str, leave: Collection[tuple[str, str]] = (),
    also: Iterable[tuple[str, str]] = (), changed: list[dict[str, str]],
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
        if table == "artifact":
            changed.extend({"target_type": table, "target_id": targets[row_id]} for row_id in _changed_file_rows(connection, list(found.items())))
    return linked


def _changed_file_rows(connection: sqlite3.Connection, pairs: list[tuple[int, int]]) -> list[int]:
    """The old ids of the ``(old id, new id)`` pairs of rows about a whole file whose recorded values disagree."""
    query = f"SELECT r.id, r.artifact_type, r.parser_name, r.title, {artifact_data_select_sql(connection, 'r')} FROM artifact r WHERE r.id = ?"
    changed = []
    for old_id, new_id in pairs:
        row = connection.execute(query, (old_id,)).fetchone()
        if row["artifact_type"] not in FILE_ROW_TYPES:
            continue
        old, new = _record(row), _record(connection.execute(query, (new_id,)).fetchone())
        if old is not None and new is not None and not _agree(old.values, new.values):
            changed.append(old_id)
    return changed


def follow_rows(
    connection: sqlite3.Connection, table: str, targets: Collection[int], previous: int, current: int,
) -> dict[int, int]:
    """``{row id in previous: row id in current}`` of the targets whose identity both imports hold equally often.

    An artifact row a newer parser reads differently is followed too (:func:`_follow_reread_rows`)."""
    keys_of = _KEYS[table]
    artifact_types: set[str] = set()
    if table == "artifact":
        types = "SELECT DISTINCT artifact_type FROM artifact WHERE id IN (SELECT value FROM json_each(?))"
        artifact_types = {str(row[0]) for row in connection.execute(types, (json.dumps(list(targets)),))}

        if any(kind.startswith("mobile-") for kind in artifact_types):
            artifact_types.update(row[0] for row in connection.execute(
                "SELECT DISTINCT artifact_type FROM artifact WHERE evidence_source_id IN (?, ?) AND parser_name = 'mobile-export'",
                (previous, current),
            ))

    folders = {source: _folder_texts(connection, source) for source in (previous, current)}
    moved = folders[previous] != folders[current]

    def digests_of(row: sqlite3.Row) -> list[str]:
        # WHY: provenance: the files taken out of an image lie in the output folder, whose path changes when the folder is moved.
        texts = folders[row["evidence_source_id"]] if moved else ()
        return [stable_payload_sha256([level, _without_folder(key, texts)]) for level, key in enumerate(keys_of(row))]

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
            if new and len(old) == len(new):
                found[row_id] = new[old.index(row_id)]
                break
    if table == "artifact" and len(found) < len(digests):
        rest = {row_id for row_id in digests if row_id not in found}
        found.update(_follow_equal_records(connection, rest, previous, current, artifact_types))
        found.update(_follow_reread_rows(connection, rest - found.keys(), previous, current, artifact_types))
    return found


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
    from ..review_carryover.comparison import _without_engine_provenance

    data = json.loads(artifact_row_data_json(row))
    output = (data.get("source_locator") or {}).get("output_name")
    group = (str(output), str(row["artifact_type"]), str(data.get("path")))
    if row["parser_name"] == _INDICATOR_PARSER or (groups is not None and group not in groups):
        return None
    kept = _without_engine_provenance({"details": _artifact_details(data)})
    return _Record(group, str(row["title"]), dict(_leaves(kept["details"])))  # type: ignore[index]


def _stated(value: object) -> object:
    """``value`` without what the program derives, inside lists too."""
    if isinstance(value, Mapping):
        return {str(key): _stated(item) for key, item in value.items() if not _is_derived(str(key), item, value)}
    return [_stated(item) for item in value] if isinstance(value, list) else value


def _follow_equal_records(
    connection: sqlite3.Connection, targets: Collection[int], previous: int, current: int, artifact_types: set[str]
) -> dict[int, int]:
    """Rows whose every evidence value is the same in both imports; only what the program derives differs.

    A new parser version alone changes the hashes over the program's own manifests in a row. As for wholly equal rows,
    both imports have to hold the record equally often, and copies keep their order."""
    groups = {
        record.group for row in _rows(connection, "artifact", previous, artifact_types)
        if int(row["id"]) in targets and (record := _record(row)) is not None
    }

    def holders(source_id: int) -> dict[str, list[int]]:
        found: dict[str, list[int]] = {}
        for row in _rows(connection, "artifact", source_id, artifact_types):
            if (record := _record(row, groups)) is not None:
                found.setdefault(stable_payload_sha256([*record.group, record.title, _stated(record.values)]), []).append(int(row["id"]))
        return found

    after = holders(current)
    return {
        row_id: new[place]
        for digest, old in holders(previous).items()
        if len(new := after.get(digest, [])) == len(old)
        for place, row_id in enumerate(old)
        if row_id in targets
    }


def _agree(old: Mapping[str, object], new: Mapping[str, object]) -> bool:
    """Whether every value both rows record is equal; one the older parser could not decode says nothing."""
    for field, value in old.items():
        other = new.get(field)
        if _is_empty(value) or _is_empty(other) or (isinstance(value, str) and "\ufffd" in value):
            continue
        if not _holds(other, value):
            return False
    return True


def _holds(new: object, old: object) -> bool:
    """Whether ``new`` records all that ``old`` does; an entry of a list may have more fields than it had."""
    if isinstance(old, Mapping) and isinstance(new, Mapping):
        return all(_is_derived(str(key), value, old) or key in new and _holds(new[key], value) for key, value in old.items())
    if isinstance(old, list) and isinstance(new, list):
        return len(old) == len(new) and all(map(_holds, new, old))
    return new == old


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


def _same_record(old: _Record, new: _Record, *, only_rows: bool, none_gone: bool) -> bool:
    """A shared name or number of the record itself, and a shared time if both record times.

    Rows that share none are the same when the new one holds every value of the old one, and both record a time or the
    file has as many rows of the type as before (``none_gone``), or when each is the one row of its type for the file and
    both record the same evidence fields with the same values."""
    # WHY: earlier imports omit the shared timestamp. A newly stated file time needs the listing as evidence.
    if "source_file_mtime" in new.values and "source_file_mtime" not in old.values:
        return False
    times = [{str(value) for _field, value in _named(record, "time")} for record in (old, new)]
    if all(times) and times[0].isdisjoint(times[1]):
        return False
    if any(new.values.get(field) == value for field, value in _named(old, "name")):
        return True
    stated = {field: value for field, value in old.values.items() if not _is_empty(value)}
    # WHY: where the source record of the old row is gone, another record of the file may hold its few values among its own.
    if (all(times) or (stated and none_gone)) and all(_holds(new.values.get(field), value) for field, value in stated.items()):
        return True
    return only_rows and old.title == new.title and _holds(new.values, old.values) and _holds(old.values, new.values)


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
    record, when they share a name or a record number, and a time if both record times. A row that records neither (a
    process of a memory image, an SSH key) is followed to a row that holds every value it states, when the file has as many
    rows of the type as before. A row about the file itself is followed when it is the only one of its type for the file in
    both imports; one of
    ``FILE_ROW_TYPES`` also when a corrected value differs, as unchanged evidence at the same path is the same file.
    May differ: values only one of them records, values the older parser could not decode, and what the program derives,
    counts or states about the row (``row_fields``).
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
            none_gone = rows_after[record.group] == rows_before[record.group]
            if _same_record(wanted[row_id], record, only_rows=rows == 1, none_gone=none_gone):
                found[row_id] = other
    of_files = {record.group: row_id for row_id, record in wanted.items() if row_id not in found and record.group[1] in FILE_ROW_TYPES}
    if of_files:
        before_file, after_file = (_rows_of(connection, source_id, artifact_types, of_files) for source_id in (previous, current))
        found.update(
            {row_id: after_file[group][0] for group, row_id in of_files.items() if len(before_file[group]) == len(after_file[group]) == 1}
        )
    rest = {record.group: row_id for row_id, record in wanted.items() if row_id not in found}
    found.update(_follow_rows_with_file_times(connection, rest, wanted, previous, current, artifact_types))
    return found


def _rows_of(
    connection: sqlite3.Connection, source_id: int, artifact_types: set[str], groups: Collection[_Group]
) -> dict[_Group, list[int]]:
    found: dict[_Group, list[int]] = {group: [] for group in groups}
    for row in _rows(connection, "artifact", source_id, artifact_types & FILE_ROW_TYPES):
        record = _record(row, groups)
        if record is not None:
            found[record.group].append(int(row["id"]))
    return found


def _follow_rows_with_file_times(
    connection: sqlite3.Connection, groups: Mapping[_Group, int], wanted: Mapping[int, _Record], previous: int, current: int,
    artifact_types: set[str],
) -> dict[int, int]:
    """Rows that are the only one of their type for a file in both imports and differ in the time of that file alone.

    WHY: provenance: versions before 2026-12-27 gave the time of the extracted copy, or that of a FAT volume as UTC."""
    if not groups:
        return {}

    def only_rows(source_id: int) -> dict[_Group, tuple[int, _Record]]:
        rows = [(int(row["id"]), record) for row in _rows(connection, "artifact", source_id, artifact_types) if (record := _record(row, groups))]
        count = Counter(record.group for _row_id, record in rows)
        return {record.group: (row_id, record) for row_id, record in rows if count[record.group] == 1}

    before, after = only_rows(previous), only_rows(current)
    file_time = "SELECT modified_at FROM file_record WHERE evidence_source_id = ? AND normalized_path = ?"
    found: dict[int, int] = {}
    for group, row_id in groups.items():
        old, new = before.get(group), after.get(group)
        if old is None or new is None or old[1].title != new[1].title:
            continue
        file = connection.execute(file_time, (current, normalize_path_for_db(group[2]))).fetchone()
        own = {field for field, value in new[1].values.items() if file is not None and value and value == file[0]}
        if own and _agree({field: value for field, value in old[1].values.items() if field not in own}, new[1].values):
            found[row_id] = new[0]
    return found
