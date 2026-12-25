"""Case JSON bookmarks of a run whose outputs a resume wrote anew.

A bookmark names its row by output file and position. When the new output holds other rows at that position, the
case DB still has the rows of the earlier import, so the row the examiner saved can be found and followed. A bookmark
on an object inside an artifact row (``/artifacts/N/details``) follows its row, and only to the same content.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path

from ..artifact_profiles import PROFILE_REF_KEY
from ..case import (
    ARTIFACT_KEYS,
    HASH_KEYS,
    PATH_KEYS,
    TIMESTAMP_KEYS,
    CaseBookmarkError,
    build_bookmark_summary,
    build_review_history_entry,
    case_json_lock,
    find_first_string,
    load_case_payload,
    load_source_payload,
    now_iso,
    resolve_case_source_row,
    resolve_pointer_tokens,
    save_case_payload,
    source_row_sha256,
    split_json_pointer,
    upsert_bookmark,
)
from ..case_db.helpers import SHARED_DETAILS_KEY
from ..case_db.row_links import _artifact_details, follow_rows
from ..case_db.run_locator import RunLocatorIndex, location_source, parse_ordinal
from ..case_db.run_search_rows import _time, import_revision
from ..case_db.schema import artifact_data_select_sql, artifact_row_data_json
from ..evidence_text import stored_path
from .comparison import _without_engine_provenance
from .rows import CASE_JSON_FILE_NAME

_ROW_TABLES = {
    ("files", "candidates"): ("file_record", ""),
    ("timeline", "events"): ("event", ""),
    ("docs", "candidates"): ("indexed_document", " AND source_type = 'document'"),
}
_NO_ROW = "the new outputs hold no single row with this evidence"
_LEFT_BEHIND = "an earlier resume could not follow this bookmark, so its position no longer names the row it was saved on"
_RETIRED_BLOCK = "the bookmark is on a block about the program itself, which the new outputs do not hold"
_NESTED_GONE = "the row was found, but the new outputs do not hold this part of it"
_NESTED_CHANGED = "the row was found, but this part of it does not hold the same content"


class _NotFollowed(Exception):
    """Why a bookmark on an object inside a row stays where it is."""


def relink_case_bookmarks(
    connection: sqlite3.Connection, output_dir: Path, outputs: Mapping[str, object], case_id: str,
    *, previous: int, current: int, same_evidence: bool,
) -> dict[str, list[dict[str, object]]]:
    """Point every bookmark whose row moved at the same evidence row; ``{"moved": [...], "not_moved": [...]}``.

    ``previous`` is the import made from the outputs the bookmarks were saved on, ``current`` the import of the
    outputs now on disk. Verdict, tags, note, times and history of a bookmark stay.
    """
    result: dict[str, list[dict[str, object]]] = {"moved": [], "not_moved": []}
    case_path = output_dir / CASE_JSON_FILE_NAME
    if not case_path.is_file():
        return result
    names = {Path(str(raw)).name: str(name) for name, raw in outputs.items() if raw and Path(str(raw)).suffix == ".json"}
    index = RunLocatorIndex(connection, case_id, outputs, output_dir=output_dir)
    index.evidence_source_id = current
    payloads: dict[str, dict[str, object]] = {}
    left_behind = _left_behind(connection, case_id)
    unshared = import_revision(connection, previous) == 1
    with case_json_lock(case_path):
        payload = load_case_payload(case_path)
        for bookmark in payload["bookmarks"]:  # type: ignore[union-attr]
            reference = bookmark.get("reference") if isinstance(bookmark, dict) else None
            if not isinstance(reference, dict) or not reference.get("row_sha256"):
                continue
            name = names.get(Path(str(reference.get("file") or "")).name)
            pointer = str(reference.get("pointer") or "")
            if name is None or not pointer:
                continue
            source_path = Path(str(outputs[name]))
            entry: dict[str, object] = {"bookmark_id": bookmark.get("bookmark_id"), "output": name, "from": pointer, "row_sha256": reference["row_sha256"]}
            try:
                if name not in payloads:
                    payloads[name] = load_source_payload(source_path)
                source = payloads[name]
                unchanged = _row_digest(source, pointer) == reference["row_sha256"]
                nested = len(split_json_pointer(pointer)) > 2
                stale = nested and (bookmark.get("bookmark_id"), pointer, reference["row_sha256"]) in left_behind
                # WHY: provenance: two events can hold the same EventData, so an equal nested object does not show that the event at this position is still the same one.
                if unchanged and (not nested or stale or previous == current):
                    continue
                if stale:
                    raise _NotFollowed(_LEFT_BEHIND)
                rows: tuple[int, int] | None = None
                if nested:
                    moved, rows = _follow_nested(connection, index, source, name, pointer, bookmark, previous, current, same_evidence=same_evidence)
                else:
                    moved = _follow_pointer(connection, index, name, pointer, bookmark, previous, current, same_evidence=same_evidence)
                if moved is None:
                    raise _NotFollowed(_NO_ROW)
                if unchanged and moved == pointer:
                    continue
                fresh: dict[str, object] = {"bookmarks": []}
                upsert_bookmark(
                    fresh, source_path=source_path.expanduser().resolve(), source_payload=source, source_pointer=moved,
                    bookmark_id=None, tags=[], remove_tags=[], note=None, review_status=None, include_in_report=None,
                )
                if rows is not None and not _same_content(connection, rows, pointer, moved, bookmark, fresh, unshared=unshared):
                    raise _NotFollowed(_NESTED_CHANGED)
            except (OSError, CaseBookmarkError, _NotFollowed) as exc:
                result["not_moved"].append({**entry, "reason": str(exc)})
                continue
            new = fresh["bookmarks"][0]  # type: ignore[index]
            review = bookmark.get("review") if isinstance(bookmark.get("review"), Mapping) else {}
            history = bookmark.get("review_history")
            bookmark.update(reference={**reference, **new["reference"]}, snapshot=new["snapshot"], summary=new["summary"])
            bookmark["review_history"] = [
                *(history if isinstance(history, list) else []),
                build_review_history_entry(
                    action="updated", at=now_iso(), status=str(review.get("status") or "unreviewed"),
                    include_in_report=bool(review.get("include_in_report")), tags=[str(tag) for tag in bookmark.get("tags") or []],
                    note=str(bookmark.get("note") or ""), changed_fields=["reference"], actor="run --resume",
                ),
            ]
            result["moved"].append({**entry, "to": moved, "new_row_sha256": new["reference"]["row_sha256"]})
        if result["moved"]:
            save_case_payload(case_path, payload)
    return result


def _row_digest(source: Mapping[str, object], pointer: str) -> str:
    try:
        return source_row_sha256(resolve_case_source_row(source, source_command=str(source.get("command") or ""), source_pointer=pointer))
    except CaseBookmarkError:
        return ""


def _follow_pointer(
    connection: sqlite3.Connection, index: RunLocatorIndex, name: str, pointer: str, bookmark: Mapping[str, object],
    previous: int, current: int, *, same_evidence: bool,
) -> str | None:
    parts = split_json_pointer(pointer)
    ordinal = parse_ordinal(parts[1]) if len(parts) == 2 else None
    if ordinal is None:
        return None
    snapshot = _snapshot(bookmark)
    if name.startswith("artifacts_"):
        table, row_id = "artifact", _artifact_row(connection, previous, name, ordinal)
        if row_id is not None and not _is_saved_row(connection, previous, _artifact_data(connection, row_id), pointer, bookmark):
            row_id = None
    elif name == "indicators":
        index.evidence_source_id, table = previous, "artifact"
        try:
            row_id = index._indicator_id(ordinal, scanner=parts[0] == "ioc_scanner_hits")
        finally:
            index.evidence_source_id = current
            index._first.clear()
    elif (name, parts[0]) in _ROW_TABLES:
        table, extra = _ROW_TABLES[name, parts[0]]
        row = connection.execute(
            f"SELECT id FROM {table} WHERE evidence_source_id = ?{extra} ORDER BY id LIMIT 1 OFFSET ?", (previous, ordinal)
        ).fetchone()
        row_id = int(row[0]) if row is not None and _shown_path(connection, table, int(row[0])) in ("", snapshot.get("path")) else None
    else:
        return None
    if row_id is None:
        return None
    new_id = follow_rows(connection, table, [row_id], previous, current, same_evidence=same_evidence).get(row_id)
    location = index.locate(table, index.links.named(table, str(new_id))) if new_id is not None else None
    cited = location_source(location) if location is not None else None
    return cited[1] if cited is not None and cited[0] == name else None


def _left_behind(connection: sqlite3.Connection, case_id: str) -> set[tuple[object, object, object]]:
    """Bookmark id, position and digest of the bookmarks earlier resumes reported as not followed."""
    events = connection.execute("SELECT params_json FROM audit_event WHERE case_id = ? AND action = 'review.bookmarks-linked'", (case_id,))
    entries = [entry for (params,) in events for entry in json.loads(params or "{}").get("not_moved") or []]
    return {(entry.get("bookmark_id"), entry.get("from"), entry.get("row_sha256")) for entry in entries}


def _follow_nested(
    connection: sqlite3.Connection, index: RunLocatorIndex, source: Mapping[str, object], name: str, pointer: str,
    bookmark: Mapping[str, object], previous: int, current: int, *, same_evidence: bool,
) -> tuple[str | None, tuple[int, int] | None]:
    """The object ``pointer`` names inside its row, in the row of ``current`` that is the same evidence, and the ids of both rows."""
    _, collection, position, *rest = pointer.split("/")
    skeleton: object = {}
    for token in reversed(split_json_pointer(pointer)[2:]):
        skeleton = {token: skeleton}
    if _resolved(_without_engine_provenance(skeleton), split_json_pointer(pointer)[2:]) is None:
        raise _NotFollowed(_RETIRED_BLOCK)
    ordinal = parse_ordinal(position)
    row_id = _artifact_row(connection, previous, name, ordinal) if ordinal is not None else None
    if row_id is None or (_lacks_row_digest(_artifact_data(connection, row_id)) and not _saved_on(connection, previous, bookmark)):
        return None, None
    new_id = follow_rows(connection, "artifact", [row_id], previous, current, same_evidence=same_evidence).get(row_id)
    location = index.locate("artifact", index.links.named("artifact", str(new_id))) if new_id is not None else None
    cited = location_source(location) if location is not None else None
    if new_id is None or cited is None or cited[0] != name:
        return None, None
    moved = "/".join([cited[1], *rest])
    if not _row_digest(source, moved):
        raise _NotFollowed(_NESTED_GONE)
    return moved, (row_id, new_id)


def _same_content(
    connection: sqlite3.Connection, rows: tuple[int, int], pointer: str, moved: str, bookmark: Mapping[str, object], fresh: Mapping[str, object],
    *, unshared: bool,
) -> bool:
    """Whether the object at ``moved`` is what the bookmark recorded at ``pointer``, without the program's statements about it.

    ``unshared``: the earlier import was made by a version that did not store the values every row of a type shares."""
    new = fresh["bookmarks"][0]  # type: ignore[index]
    if new["reference"]["row_sha256"] == bookmark["reference"]["row_sha256"]:  # type: ignore[index]
        return True
    recorded = _snapshot(bookmark)
    # WHY: provenance: an object without a name or a path is summarized by its position in the output, which the move changes.
    shown = {**new["snapshot"], "summary": str(new["snapshot"]["summary"]).replace(moved, pointer)}
    if shown != recorded and new["snapshot"] != recorded:
        return False
    # WHY: provenance: the import keeps every value of a row that its type does not share, so two imports show a value that changed.
    before, after = (_artifact_data(connection, row_id) for row_id in rows)
    details = _artifact_details(before), _artifact_details(after)
    if unshared and isinstance(shared := after.get(SHARED_DETAILS_KEY), Mapping):
        details = details[0], {key: value for key, value in details[1].items() if key in details[0] or key not in shared}
    old, current = (
        _resolved(_without_engine_provenance({**data, "details": held}), split_json_pointer(pointer)[2:])
        for data, held in zip((before, after), details, strict=True)
    )
    return old is not None and old == current


def _resolved(row: object, tokens: list[str]) -> object:
    try:
        return resolve_pointer_tokens(row, tokens)
    except CaseBookmarkError:
        return None


def _shown_path(connection: sqlite3.Connection, table: str, row_id: int) -> str:
    """The path of an imported row, to check that a bookmark position still means the row it was saved on."""
    linked = "LEFT JOIN file_record f ON f.id = r.file_record_id WHERE r.id = ?"
    sql = {
        "file_record": "SELECT path, path, normalized_path FROM file_record WHERE id = ?",
        "event": f"SELECT r.target, f.path, f.normalized_path FROM event r {linked}",
        "indexed_document": f"SELECT f.path, f.path, f.normalized_path FROM indexed_document r {linked}",
    }[table]
    shown, file_path, file_key = (str(value or "") for value in connection.execute(sql, (row_id,)).fetchone())
    return stored_path(shown, file_key) if shown == file_path else shown


def _artifact_row(connection: sqlite3.Connection, source_id: int, output_name: str, row_index: int) -> int | None:
    row = connection.execute(
        "SELECT id FROM artifact WHERE evidence_source_id = ? "
        "AND json_extract(data_json, '$.source_locator.output_name') = ? AND json_extract(data_json, '$.source_locator.row_index') = ? LIMIT 1",
        (source_id, output_name, row_index),
    ).fetchone()
    return int(row[0]) if row is not None else None


def _artifact_data(connection: sqlite3.Connection, row_id: int) -> dict[str, object]:
    data = json.loads(artifact_row_data_json(connection.execute(f"SELECT {artifact_data_select_sql(connection)} FROM artifact WHERE id = ?", (row_id,)).fetchone()))
    data.pop("source_locator", None)
    return data


def _snapshot(bookmark: Mapping[str, object]) -> Mapping[str, object]:
    snapshot = bookmark.get("snapshot")
    return snapshot if isinstance(snapshot, Mapping) else {}


def _lacks_row_digest(data: Mapping[str, object]) -> bool:
    """Whether an older version imported the row without the values its type shares and without the digest of the whole row."""
    return bool(data.get(PROFILE_REF_KEY)) and not data.get("indexed_row_sha256")


def _is_saved_row(connection: sqlite3.Connection, source_id: int, data: Mapping[str, object], pointer: str, bookmark: Mapping[str, object]) -> bool:
    """Whether an imported artifact row is the one the bookmark was saved on: by the row digest, or by what the bookmark shows of the row."""
    if not _lacks_row_digest(data):
        return (data.get("indexed_row_sha256") or source_row_sha256(data)) == bookmark["reference"]["row_sha256"]  # type: ignore[index]
    snapshot, path = _snapshot(bookmark), find_first_string(data, PATH_KEYS)
    shown = {"hash": HASH_KEYS, "timestamp": TIMESTAMP_KEYS, "artifact_key": ARTIFACT_KEYS}
    held = {name: find_first_string(data, keys) for name, keys in shown.items()}
    return (
        path is not None and path == snapshot.get("path")
        and build_bookmark_summary(data, path, pointer) == snapshot.get("summary")
        and all(value is None or value == snapshot.get(name) for name, value in held.items())
        and _saved_on(connection, source_id, bookmark)
    )


def _saved_on(connection: sqlite3.Connection, source_id: int, bookmark: Mapping[str, object]) -> bool:
    """Whether the bookmark was saved after the import, so its position is one in the outputs the import read."""
    # WHY: provenance: older versions wrote outputs anew on resume and left the bookmarks at their positions; events of one log show the same path.
    added, saved = (_time(value) for value in (
        connection.execute("SELECT added_at FROM evidence_source WHERE id = ?", (source_id,)).fetchone()[0], bookmark.get("updated_at"),
    ))
    return added is not None and saved is not None and added <= saved
