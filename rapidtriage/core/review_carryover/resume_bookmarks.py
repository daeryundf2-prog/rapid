"""Case JSON bookmarks of a run whose outputs a resume wrote anew.

A bookmark names its row by output file and position. When the new output holds other rows at that position, the
case DB still has the rows of the earlier import, so the row the examiner saved can be found and followed.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from pathlib import Path

from ..bookmark_state import EARLIER_KEY, set_aside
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
from ..case_db.earlier_decisions import (
    NO_SINGLE_ROW,
    SET_ASIDE,
    UNFINISHED,
    import_evidence,
    why_not_same,
)
from ..case_db.helpers import normalize_path_for_db
from ..case_db.output_contents import output_contents
from ..case_db.row_links import follow_rows
from ..case_db.run_attribution import import_receipt, imports_of_outputs
from ..case_db.run_locator import RunLocatorIndex, location_source, parse_ordinal
from ..case_db.schema import artifact_data_select_sql, artifact_row_data_json
from ..emptied_results import EMPTIED_NAME, is_row
from ..evidence_state import NO_STATE, EvidenceState
from ..evidence_text import stored_path
from ..filetime import parse_iso_utc
from .rows import CASE_JSON_FILE_NAME

NO_IMPORT = "북마크를 저장한 결과가 케이스 DB에 없어 어떤 증거에서 나온 행인지 확인할 수 없습니다"
OUTPUT_GONE = "지금 결과에 북마크를 저장한 산출물이 없습니다"
_ROW_TABLES = {
    ("files", "candidates"): ("file_record", ""),
    ("timeline", "events"): ("event", ""),
    ("docs", "candidates"): ("indexed_document", " AND source_type = 'document'"),
}
# WHY: evidence: these lists show files that the case DB holds once, so their rows are found by the path, not by the position.
_LISTS_BY_PATH = {
    ("files", "inventory"): ("file_record", "JOIN file_record f ON f.id = r.id"),
    ("docs", "results"): ("indexed_document", "JOIN file_record f ON f.id = r.file_record_id AND r.source_type = 'document'"),
}


def relink_case_bookmarks(
    connection: sqlite3.Connection, output_dir: Path, outputs: Mapping[str, object], case_id: str,
    *, current: int, evidence: EvidenceState, made_now: Collection[int] = (),
    legacy_digest: Callable[[], str] | None = None,
) -> dict[str, list[dict[str, object]]]:
    """Point every bookmark whose row moved at the same evidence row; ``{"moved": [...], "not_moved": [...]}``.

    ``current`` is the import of the outputs now on disk, made from ``evidence``; ``made_now`` names it when no bookmark can be
    from it yet. A bookmark follows only from the import that read the output file it was saved on, and only when that one
    read the same evidence. Any other one keeps its place, gets the reason in ``earlier`` and waits for the examiner. Verdict,
    tags, note, times and history of a bookmark stay.
    """
    result: dict[str, list[dict[str, object]]] = {"moved": [], "not_moved": []}
    case_path = output_dir / CASE_JSON_FILE_NAME
    if not case_path.is_file():
        return result
    index = RunLocatorIndex(connection, case_id, outputs, output_dir=output_dir)
    index.evidence_source_id = current
    payloads: dict[str, dict[str, object]] = {}
    present = output_contents(outputs)
    saved_on = imports_of_outputs(connection)
    times = _import_times(connection, case_id)
    reasons: dict[int, str] = {}
    listed = False
    waiting: list[tuple[dict[str, object], str | None, int, str]] = []
    with case_json_lock(case_path):
        payload = load_case_payload(case_path)
        for bookmark in payload["bookmarks"]:  # type: ignore[union-attr]
            reference = bookmark.get("reference") if isinstance(bookmark, dict) else None
            if not isinstance(reference, dict) or set_aside(bookmark):
                continue
            name, saved = _output_name(outputs, reference), str(reference.get("output_content") or "")
            imports = [(output, source) for (output, mark), sources in saved_on.items() if mark == saved and name in (output, None) for source in sources if source not in made_now]
            if name is None and not imports:
                # WHY: provenance: an indicator or a file comparison names its own file, not a row of a run output.
                continue
            for _output, source_id in imports:
                if source_id not in reasons:
                    reasons[source_id] = why_not_same(import_evidence(connection, case_id, source_id), evidence, legacy_digest=legacy_digest)
            # WHY: evidence: an import of a stopped run also read the output files that the run before it had finished.
            imports = [item for item in imports if reasons[item[1]] != UNFINISHED] or imports
            # WHY: evidence: changed evidence can give an output with the same content, so the import before the bookmark and the
            # one after it, which may have read what a stopped run left, must both be proven.
            imports = _around(imports, times, _saved_at(bookmark))
            problem = next((reasons[source] for _output, source in imports if reasons[source]), "") if imports else NO_IMPORT if saved else NO_STATE.reason
            if not problem and name is not None and saved == present.get(name):
                listed |= bookmark.pop(EARLIER_KEY, None) is not None
                continue
            waiting.append((bookmark, name, imports[-1][1] if imports else 0, problem or (OUTPUT_GONE if name is None else "")))
        followed = follow_bookmarks(connection, index, [(item, name or "", source) for item, name, source, problem in waiting if not problem], current)
        for bookmark, name, _source, problem in waiting:
            reference = bookmark["reference"]
            entry: dict[str, object] = {
                "bookmark_id": bookmark.get("bookmark_id"), "output": name or "", "from": reference.get("pointer"), "row_sha256": reference.get("row_sha256"),
            }
            if not problem:
                try:
                    moved = next(followed)
                    if moved is None:
                        problem = NO_SINGLE_ROW
                    else:
                        source_path = Path(str(outputs[name]))
                        if name not in payloads:
                            payloads[name] = load_source_payload(source_path)
                        digest = _put_on_row(bookmark, source_path, payloads[name], moved, actor="run --resume")
                        bookmark.pop(EARLIER_KEY, None)
                        result["moved"].append({**entry, "to": moved, "new_row_sha256": digest})
                except (OSError, CaseBookmarkError) as exc:
                    problem = f"지금 결과를 읽지 못해 같은 행을 찾지 못했습니다({exc})"
            if problem:
                bookmark[EARLIER_KEY] = {"reason": problem, "at": now_iso()}
                result["not_moved"].append({**entry, "reason": problem})
        if listed or any(result.values()):
            save_case_payload(case_path, payload)
    return result


def set_bookmark_aside(bookmark: dict[str, object], reason: str, *, actor: str) -> None:
    """The examiner's answer to a bookmark that waits: it stays where it was made and is on no present row."""
    earlier = bookmark.get(EARLIER_KEY)
    bookmark[EARLIER_KEY] = {
        "reason": reason, "at": now_iso(), **(earlier if isinstance(earlier, Mapping) else {}),
        "answer": SET_ASIDE, "answered_by": actor, "answered_at": now_iso(),
    }


def confirm_bookmark(
    connection: sqlite3.Connection, output_dir: Path, outputs: Mapping[str, object], case_id: str,
    bookmark: dict[str, object], *, present: int, actor: str,
) -> bool:
    """Put a bookmark that waits on the row at its place in the present results; ``False`` when no single row stands there."""
    (place,) = proposed_places(connection, output_dir, outputs, case_id, [bookmark], present=present)
    if place is None:
        return False
    name, pointer = place
    source_path = Path(str(outputs[name]))
    _put_on_row(bookmark, source_path, load_source_payload(source_path), pointer, actor=actor)
    bookmark.pop(EARLIER_KEY, None)
    return True


def proposed_places(
    connection: sqlite3.Connection, output_dir: Path, outputs: Mapping[str, object], case_id: str,
    bookmarks: Sequence[Mapping[str, object]], *, present: int,
) -> list[tuple[str, str] | None]:
    """For each waiting bookmark ``(output name, pointer)`` of the row of the present results at its place, where there is one.

    WHY: evidence: only a proposal for the examiner to look at. A bookmark of an earlier version does not name the output it was
    saved on; the last results before it was saved are taken for it."""
    index = RunLocatorIndex(connection, case_id, outputs, output_dir=output_dir)
    index.evidence_source_id = present
    saved_on = imports_of_outputs(connection)
    times = _import_times(connection, case_id)
    others = [("", source) for source in sorted({source for sources in saved_on.values() for source in sources} - {present})]
    named = []
    for bookmark in bookmarks:
        reference = bookmark.get("reference")
        reference = reference if isinstance(reference, Mapping) else {}
        name, saved = _output_name(outputs, reference), reference.get("output_content")
        sources = saved_on.get((name or "", str(saved)), []) if saved else [source for _name, source in _around(others, times, _saved_at(bookmark))[:1]]
        named.append((bookmark, name, sources[-1]) if name is not None and sources else None)
    followed = follow_bookmarks(connection, index, [item for item in named if item is not None], present, proposing=True)
    pointers = [next(followed) if item is not None else None for item in named]
    places: list[tuple[str, str] | None] = []
    payloads: dict[str, dict[str, object]] = {}
    for bookmark, item, pointer in zip(bookmarks, named, pointers, strict=True):
        if item is not None and pointer is not None:
            places.append((item[1], pointer))
        else:
            places.append(_same_row_in_place(outputs, bookmark, payloads))
    return places


def _same_row_in_place(
    outputs: Mapping[str, object], bookmark: Mapping[str, object], payloads: dict[str, dict[str, object]]
) -> tuple[str, str] | None:
    """The place a bookmark names when the present output holds the very row there that it was saved on.

    WHY: provenance: an earlier version could write the same rows again without a new import."""
    reference = bookmark.get("reference")
    name = _output_name(outputs, reference) if isinstance(reference, Mapping) else None
    if name is None or not isinstance(reference, Mapping):
        return None
    pointer = str(reference.get("pointer") or "")
    try:
        if name not in payloads:
            payloads[name] = load_source_payload(Path(str(outputs[name])))
        row = resolve_case_source_row(payloads[name], source_command=str(payloads[name].get("command") or ""), source_pointer=pointer)
        return (name, pointer) if is_row(Path(str(outputs[name])), source_row_sha256(row), reference.get("row_sha256")) else None
    except (OSError, CaseBookmarkError):
        return None


def _saved_at(bookmark: Mapping[str, object]) -> dt.datetime | None:
    """When a bookmark was put on the row it names."""
    history = bookmark.get("review_history")
    moves = [entry.get("at") for entry in history if isinstance(entry, Mapping) and "reference" in (entry.get("changed_fields") or [])] if isinstance(history, list) else []
    return parse_iso_utc(moves[-1] if moves else bookmark.get("created_at"))


def _import_times(connection: sqlite3.Connection, case_id: str) -> dict[int, dt.datetime]:
    receipts = {int(row[0]): import_receipt(connection, case_id, int(row[0])) for row in connection.execute("SELECT id FROM evidence_source WHERE case_id = ?", (case_id,))}
    return {source: at for source, receipt in receipts.items() if receipt is not None and (at := parse_iso_utc(receipt[1])) is not None}


def _around(imports: list[tuple[str, int]], times: Mapping[int, dt.datetime], saved: dt.datetime | None) -> list[tuple[str, int]]:
    """The last import before a bookmark was saved and the first one after it; all of them when the times do not say."""
    if saved is None or any(source not in times for _name, source in imports):
        return imports
    before = [item for item in imports if times[item[1]] <= saved]
    return [*before[-1:], *[item for item in imports if times[item[1]] > saved][:1]]


def _output_name(outputs: Mapping[str, object], reference: Mapping[str, object]) -> str | None:
    file_name = Path(str(reference.get("file") or "")).name
    return next((str(name) for name, raw in outputs.items() if raw and Path(str(raw)).name == file_name and file_name.endswith(".json")), None)


def _put_on_row(bookmark: dict[str, object], source_path: Path, source: dict[str, object], pointer: str, *, actor: str) -> str:
    """Point ``bookmark`` at another row and note it in its history; the digest of the row."""
    fresh: dict[str, object] = {"bookmarks": []}
    upsert_bookmark(
        fresh, source_path=source_path.expanduser().resolve(), source_payload=source, source_pointer=pointer,
        bookmark_id=None, tags=[], remove_tags=[], note=None, review_status=None, include_in_report=None,
    )
    new = fresh["bookmarks"][0]  # type: ignore[index]
    review = bookmark.get("review") if isinstance(bookmark.get("review"), Mapping) else {}
    history = bookmark.get("review_history")
    before = bookmark.get("snapshot")
    if isinstance(before, Mapping) and before.get("hash") and before.get("path") == new["snapshot"].get("path") and not new["snapshot"].get("hash"):
        # WHY: evidence: this digest was taken at the review; without it the report cannot say that the file changed since.
        new["snapshot"]["hash"] = before["hash"]
    bookmark.update(reference={**bookmark["reference"], **new["reference"]}, snapshot=new["snapshot"], summary=new["summary"])  # type: ignore[dict-item]
    bookmark["review_history"] = [
        *(history if isinstance(history, list) else []),
        build_review_history_entry(
            action="updated", at=now_iso(), status=str(review.get("status") or "unreviewed"),  # type: ignore[union-attr]
            include_in_report=bool(review.get("include_in_report")), tags=[str(tag) for tag in bookmark.get("tags") or []],  # type: ignore[union-attr]
            note=str(bookmark.get("note") or ""), changed_fields=["reference"], actor=actor,
        ),
    ]
    return str(new["reference"]["row_sha256"])


def follow_bookmarks(
    connection: sqlite3.Connection, index: RunLocatorIndex, bookmarks: Sequence[tuple[Mapping[str, object], str, int]], current: int,
    *, proposing: bool = False,
) -> Iterator[str | None]:
    """For each ``(bookmark, output name, import it was saved on)`` the pointer of the same row in import ``current``, or ``None``.

    The rows of one import are read once for all of them."""
    earlier: dict[int, RunLocatorIndex] = {}
    for _bookmark, _name, previous in bookmarks:
        if previous not in earlier:
            earlier[previous] = index.of_import(previous)
    rows = [_saved_row(connection, earlier[previous], name, bookmark, previous) for bookmark, name, previous in bookmarks]
    groups: dict[tuple[str, int], set[int]] = {}
    for (_bookmark, _name, previous), row in zip(bookmarks, rows, strict=True):
        if row is not None:
            groups.setdefault((row[0], previous), set()).add(row[1])
    found = {group: follow_rows(connection, group[0], row_ids, group[1], current, proposing=proposing) for group, row_ids in groups.items()}
    for (bookmark, name, previous), row in zip(bookmarks, rows, strict=True):
        new_id = found[row[0], previous].get(row[1]) if row is not None else None
        location = index.locate(row[0], index.links.named(row[0], str(new_id))) if row is not None and new_id is not None else None
        if location is None:
            yield None
        elif str(bookmark["reference"]["pointer"]).startswith("/results/"):  # type: ignore[index]
            yield location.get("results_locator")
        else:
            cited = location_source(location)
            yield cited[1] if cited is not None and cited[0] == name else None


def _saved_row(
    connection: sqlite3.Connection, index: RunLocatorIndex, name: str, bookmark: Mapping[str, object], previous: int,
) -> tuple[str, int] | None:
    """``(table, row id)`` of the row in import ``previous`` that a bookmark was saved on."""
    reference = bookmark["reference"]
    assert isinstance(reference, Mapping)
    parts = split_json_pointer(str(reference.get("pointer") or ""))
    ordinal = parse_ordinal(parts[1]) if len(parts) == 2 else None
    if ordinal is None:
        return None
    snapshot = bookmark.get("snapshot") if isinstance(bookmark.get("snapshot"), Mapping) else {}
    if name.startswith("artifacts_"):
        table, row_id = "artifact", _artifact_row(connection, index, name, ordinal, str(reference.get("row_sha256") or ""))
    elif name == "indicators":
        table, row_id = "artifact", index._indicator_id(ordinal, scanner=parts[0] == "ioc_scanner_hits")
    elif (name, parts[0]) in _ROW_TABLES:
        table, extra = _ROW_TABLES[name, parts[0]]
        row = connection.execute(
            f"SELECT id FROM {table} WHERE evidence_source_id = ?{extra} ORDER BY id LIMIT 1 OFFSET ?", (previous, ordinal)
        ).fetchone()
        row_id = int(row[0]) if row is not None and _shown_path(connection, table, int(row[0])) in ("", snapshot.get("path")) else None
    elif (name, parts[0]) in _LISTS_BY_PATH:
        table, extra = _LISTS_BY_PATH[name, parts[0]]
        rows = connection.execute(
            f"SELECT r.id FROM {table} r {extra} WHERE r.evidence_source_id = ? AND f.normalized_path = ? ORDER BY r.id",
            (previous, normalize_path_for_db(str(snapshot.get("path") or ""))),
        ).fetchall()
        named = [int(row[0]) for row in rows if _shown_path(connection, table, int(row[0])) == snapshot.get("path")]
        row_id = named[0] if named else None
    else:
        return None
    return (table, row_id) if row_id is not None else None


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


def _artifact_row(connection: sqlite3.Connection, index: RunLocatorIndex, output_name: str, row_index: int, digest: str) -> int | None:
    row = connection.execute(
        f"SELECT id, {artifact_data_select_sql(connection)} FROM artifact WHERE id = ?", (index._artifact_id(output_name, row_index),)
    ).fetchone()
    if row is None:
        return None
    data = json.loads(artifact_row_data_json(row))
    data.pop("source_locator", None)
    now = str(data.get("indexed_row_sha256") or source_row_sha256(data))
    return int(row["id"]) if now == digest or index.output_dir is not None and is_row(index.output_dir / EMPTIED_NAME, now, digest) else None
