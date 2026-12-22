"""Case JSON bookmarks of a run whose outputs a resume wrote anew.

A bookmark names its row by output file and position. When the new output holds other rows at that position, the
case DB still has the rows of the earlier import, so the row the examiner saved can be found and followed.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path

from ..case import (
    CaseBookmarkError,
    build_review_history_entry,
    case_json_lock,
    load_case_payload,
    load_source_payload,
    now_iso,
    resolve_case_source_row,
    save_case_payload,
    source_row_sha256,
    split_json_pointer,
    upsert_bookmark,
)
from ..case_db.row_links import follow_rows
from ..case_db.run_locator import RunLocatorIndex, location_source, parse_ordinal
from ..case_db.schema import artifact_data_select_sql, artifact_row_data_json
from ..evidence_text import stored_path
from .rows import CASE_JSON_FILE_NAME

_ROW_TABLES = {
    ("files", "candidates"): ("file_record", ""),
    ("timeline", "events"): ("event", ""),
    ("docs", "candidates"): ("indexed_document", " AND source_type = 'document'"),
}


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
                if _row_digest(source, pointer) == reference["row_sha256"]:
                    continue
                moved = _follow_pointer(connection, index, name, pointer, bookmark, previous, current, same_evidence=same_evidence)
                if moved is None:
                    result["not_moved"].append({**entry, "reason": "the new outputs hold no single row with this evidence"})
                    continue
                fresh: dict[str, object] = {"bookmarks": []}
                upsert_bookmark(
                    fresh, source_path=source_path.expanduser().resolve(), source_payload=source, source_pointer=moved,
                    bookmark_id=None, tags=[], remove_tags=[], note=None, review_status=None, include_in_report=None,
                )
            except (OSError, CaseBookmarkError) as exc:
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
    snapshot = bookmark.get("snapshot") if isinstance(bookmark.get("snapshot"), Mapping) else {}
    if name.startswith("artifacts_"):
        table, row_id = "artifact", _artifact_row(connection, previous, name, ordinal, str(bookmark["reference"]["row_sha256"]))  # type: ignore[index]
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


def _artifact_row(connection: sqlite3.Connection, previous: int, output_name: str, row_index: int, digest: str) -> int | None:
    row = connection.execute(
        f"SELECT id, {artifact_data_select_sql(connection)} FROM artifact WHERE evidence_source_id = ? "
        "AND json_extract(data_json, '$.source_locator.output_name') = ? AND json_extract(data_json, '$.source_locator.row_index') = ? LIMIT 1",
        (previous, output_name, row_index),
    ).fetchone()
    if row is None:
        return None
    data = json.loads(artifact_row_data_json(row))
    data.pop("source_locator", None)
    return int(row["id"]) if (data.get("indexed_row_sha256") or source_row_sha256(data)) == digest else None
