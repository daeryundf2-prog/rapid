"""Case-DB review marks as case bookmarks for the run's submission.

A run's review decisions live in two stores: case-JSON bookmarks
(``rapidtriage-case.json``, ``/bookmarks``) and case-DB review marks
(``review_mark`` in ``rapidtriage-case.db``, the V2 review board). The
submission (manifest, case report, reviewer bundle) reads one case payload:
:func:`review_mark_bookmarks` turns every active mark of the run's case into a
bookmark of the same shape -- the cited output row, its row digest and
snapshot -- so a mark flagged for the report reaches every submission output.
A mark whose row cannot be cited keeps a bookmark with
``reference.case_db.unresolved_reason``; the manifest lists it as missing and
the report and bundle stop on it instead of leaving it out.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Mapping
from pathlib import Path

from .bookmark_state import EARLIER_KEY, bookmark_waits, set_aside
from .case import (
    CaseBookmarkError,
    build_bookmark_snapshot,
    build_case_summary,
    build_review_state,
    load_case_payload,
    load_source_payload,
    normalize_tags,
    upsert_bookmark,
)
from .case_db.earlier_decisions import earlier_decisions, earlier_targets
from .case_db.reading import reading_table
from .case_db.review import load_review_target_match
from .case_db.review_conflict import ACTIVE_MARK_SQL
from .case_db.review_tools import target_hashes
from .case_db.review_verdict import (
    mark_tag_edits,
    review_field_times_sql,
    tag_edits,
    verdict_select_sql,
)
from .case_db.run_locator import RunLocatorIndex, location_source
from .moved_run import evidence_locator
from .submission import bookmarks_here

# Why a mark has no citable output row (``reference.case_db.unresolved_reason``).
MARK_ROW_NOT_FOUND = "review-mark-row-not-found"
MARK_NOT_CITABLE = "review-mark-not-citable"
MARK_SOURCE_UNREADABLE = "review-mark-source-unreadable"


def review_mark_bookmarks(
    database: Path,
    case_id: str,
    outputs: Mapping[str, object],
    *,
    output_dir: Path,
) -> list[dict[str, object]]:
    """Every active review mark of ``case_id`` as a case bookmark (oldest first).

    A mark on a row of earlier results that waits for the examiner has the reason in ``earlier``; one that was confirmed on
    the present row or set aside is left out.

    ``outputs`` is the run summary's output map; only outputs under
    ``output_dir`` are read. No case DB (or one without review tables) has no
    marks; one that cannot be read raises ``CaseDatabaseUnreadableError``."""
    output_root = output_dir.expanduser().resolve()
    with reading_table(database, "review_mark") as connection:
        if connection is None:
            return []
        rows = connection.execute(
            "SELECT citation_id, target_type, target_id, status, tags_json, note, include_in_report, "
            f"reviewer, created_at, updated_at, {verdict_select_sql(connection)}, {review_field_times_sql(connection)} "
            f"FROM review_mark WHERE case_id = ? AND {ACTIVE_MARK_SQL} ORDER BY id",
            (case_id,),
        ).fetchall()
        index = RunLocatorIndex(connection, case_id, outputs, output_dir=output_root)
        earlier = earlier_targets(connection, case_id, index.evidence_source_id)
        waiting = {(item.target_type, item.target_id): item.reason for item in earlier_decisions(connection, case_id, index.evidence_source_id) if not item.notes_only} if earlier else {}
        sources: dict[Path, dict[str, object]] = {}
        bookmarks: list[dict[str, object]] = []
        for row in rows:
            citation_id, target_type, target_id = str(row[0]), str(row[1]), str(row[2])
            if (target_type, target_id) in earlier and (target_type, target_id) not in waiting:
                continue
            try:
                tags = normalize_tags(json.loads(str(row[4] or "[]")))
            except json.JSONDecodeError:
                tags = []
            status_by, status_at, flag_at, note_at = (str(value or "") for value in row[10:14])
            tags_added, tags_removed = mark_tag_edits(connection, case_id, target_type, target_id)
            updated_at = str(row[9] or "")
            if not status_at and str(row[3] or "unreviewed") != "unreviewed":
                # WHY: provenance: a mark older than the review history names only its last edit.
                status_by, status_at = str(row[7] or ""), updated_at
            if row[6] and not flag_at:
                flag_at = updated_at
            if row[8] == updated_at and _moment(status_at) > _moment(updated_at):
                status_at = updated_at
            mark = {
                "citation_id": citation_id,
                "status": str(row[3] or "unreviewed"),
                "tags": tags,
                "note": str(row[5] or ""),
                "include_in_report": bool(row[6]),
                "created_at": str(row[8] or ""),
                "updated_at": updated_at,
                "status_at": status_at,
            }
            case_db = {
                "database": str(database),
                "case_id": case_id,
                "citation_id": citation_id,
                "target_type": target_type,
                "target_id": target_id,
                "reviewer": str(row[7] or ""),
                "status_by": status_by,
                "status_at": mark["status_at"],
                "report_flag_at": flag_at,
                "note_at": note_at or (updated_at if row[5] else ""),
                "tags_added": {tag: tags_added.get(tag) or updated_at for tag in tags},
                "tags_removed": {tag: at for tag, at in tags_removed.items() if tag not in tags},
            }
            listed = waiting.get((target_type, target_id))
            location = index.locate(target_type, target_id) if listed is None else None
            source = location_source(location) if location is not None else None
            reason = MARK_ROW_NOT_FOUND if location is None else MARK_NOT_CITABLE if source is None else ""
            bookmark = None
            if source is not None:
                output_name, pointer = source
                case_db["locator"] = dict(location or {})
                try:
                    bookmark = _mark_bookmark(mark, _output_file(outputs, output_name, output_root), pointer, sources)
                except (OSError, CaseBookmarkError) as exc:
                    reason = MARK_SOURCE_UNREADABLE
                    case_db["unresolved_detail"] = str(exc)
            if bookmark is None:
                match = load_review_target_match(connection, case_id, target_type=target_type, target_id=target_id)
                bookmark = _unresolved_bookmark(mark, match)
                if listed is not None:
                    bookmark[EARLIER_KEY] = {"reason": listed}
                else:
                    case_db["unresolved_reason"] = reason
            elif target_type in ("file_record", "indexed_document") and not bookmark["snapshot"].get("hash"):
                hashes = target_hashes(connection, target_type, target_id)
                bookmark["snapshot"]["hash"] = hashes.get("hash_sha256") or hashes.get("hash_sha1") or hashes.get("hash_md5")
            bookmark["reference"]["case_db"] = case_db
            bookmarks.append(bookmark)
        return bookmarks


def with_review_marks(case_payload: Mapping[str, object], marks: list[dict[str, object]]) -> dict[str, object]:
    """``case_payload`` plus the case-DB mark bookmarks, with the summary recounted.

    A case-JSON bookmark and a mark on the same output row are one decision:
    each field follows its own last edit (a mark wins a tie), and a tag of either stays until one takes it off."""
    existing = case_payload.get("bookmarks")
    # WHY: a verdict saved to rapidtriage-case.json while the case DB was unavailable and a later
    # board mark on the same evidence row would otherwise reach the report twice, or keep a row the
    # board excluded.
    mark_by_row = {key: mark for mark in marks if (key := _row_key(mark)) is not None}
    superseded: set[int] = set()
    kept: list[object] = []
    for bookmark in existing if isinstance(existing, list) else []:
        key = _row_key(bookmark) if isinstance(bookmark, Mapping) else None
        mark = mark_by_row.get(key) if key is not None else None
        if mark is None:
            kept.append(bookmark)
        else:
            kept.append(_merged_bookmark(bookmark, mark))
            superseded.add(id(mark))
    bookmarks = [*kept, *(mark for mark in marks if id(mark) not in superseded)]
    return {**case_payload, "bookmarks": bookmarks, "summary": build_case_summary(bookmarks)}


def _row_key(bookmark: Mapping[str, object]) -> tuple[str, str, str] | None:
    """The cited output row (output file name, pointer, row digest); ``None`` for a row that cannot be matched."""
    reference = bookmark.get("reference")
    if not isinstance(reference, Mapping):
        return None
    file, pointer, digest = (str(reference.get(key) or "") for key in ("file", "pointer", "row_sha256"))
    if not (file and pointer and digest):
        return None
    # WHY: the output file name, not its absolute path: a moved run keeps the case-JSON bookmark's
    # old path, while the row digest still pins the same evidence row.
    return Path(file).name, pointer, digest


def _merged_bookmark(bookmark: Mapping[str, object], mark: dict[str, object]) -> dict[str, object]:
    """A change of one review field never takes the other store's defaults for deliberate edits."""
    db = mark["reference"]["case_db"]
    changed: dict[str, object] = {}
    tag_states: list[tuple[object, list[str], list[str]]] = []
    actor = ""
    for entry in bookmark.get("review_history") or ():
        if not isinstance(entry, Mapping):
            continue
        fields = entry.get("changed_fields") or ()
        if "reference" in fields:
            changed.clear()
            tag_states.clear()
            actor = ""
            fields = ("review", "note")
        created = "review" in fields
        if "review.status" in fields or (created and entry.get("status") not in (None, "unreviewed")):
            changed["status"] = entry.get("at")
            actor = str(entry.get("actor") or "")
        if "review.include_in_report" in fields or (created and entry.get("include_in_report")):
            changed["report_flag"] = entry.get("at")
        if "note" in fields and (not created or entry.get("note")):
            changed["note"] = entry.get("at")
        tag_states.append((entry.get("at"), normalize_tags(entry.get("tags")), normalize_tags(entry.get("removed_tags"))))
    if not bookmark.get("review_history"):
        review = bookmark.get("review") or {}
        tag_states.append((bookmark.get("updated_at"), normalize_tags(bookmark.get("tags")), []))
        changed = {key: bookmark.get("updated_at") for key, value in (
            ("status", review.get("status") != "unreviewed"), ("report_flag", review.get("include_in_report")),
            ("note", bookmark.get("note")),
        ) if value}

    times = {field: db.get(f"{field}_at") for field in ("status", "report_flag", "note")}
    if mark.get("updated_at"):
        times = {field: min(str(at or ""), str(mark["updated_at"]), key=_moment) for field, at in times.items()}
    # WHY: verdict: excluding a row takes it out of the report without a word about the flag of the other store.
    for store, edits in ((bookmark, changed), (mark, times)):
        if (store.get("review") or {}).get("status") == "excluded":
            edits["report_flag"] = max(str(edits.get("report_flag") or ""), str(edits.get("status") or ""), key=_moment)

    def latest(field: str) -> Mapping[str, object]:
        return bookmark if _moment(changed.get(field)) > _moment(times[field]) else mark

    verdict = latest("status")
    flag = latest("report_flag").get("review") or {}
    review = {**verdict["review"], "include_in_report": bool(flag.get("include_in_report"))}
    added, removed = tag_edits(tag_states)
    tags = [tag for tag in mark["tags"] if _moment(removed.get(tag)) <= _moment(db["tags_added"].get(tag))]
    tags += [tag for tag in normalize_tags(bookmark.get("tags")) if tag not in tags and _moment(db["tags_removed"].get(tag)) <= _moment(added.get(tag))]
    result = {**verdict, "review": review, "tags": tags, "note": latest("note").get("note") or ""}
    if verdict is bookmark:
        origin = {**db, "status_by": actor, "status_at": changed["status"], "status_source": "case-json"}
        result["reference"] = {**bookmark["reference"], "case_db": origin}
    return result


def _moment(raw: object) -> dt.datetime:
    value = str(raw or "")
    try:
        moment = dt.datetime.fromisoformat(value)
    except ValueError:
        return dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=dt.timezone.utc)


def present_case(case_path: Path, summary: Mapping[str, object]) -> dict[str, object]:
    """The case JSON of a run with the decisions on its present results, its files where they are now (:func:`split_earlier`)."""
    return split_earlier(bookmarks_here(load_case_payload(case_path), evidence_locator(summary)))


def split_earlier(case_payload: Mapping[str, object]) -> dict[str, object]:
    """``case_payload`` with only the decisions on rows of the present results in ``bookmarks``.

    WHY: evidence: the others were made on evidence that is not proven the same. They go to ``earlier_decisions``, so that a
    report counts them and carries none. One that the examiner set aside is in neither."""
    bookmarks = case_payload.get("bookmarks")
    here, waiting = [], []
    for bookmark in bookmarks if isinstance(bookmarks, list) else []:
        reason = bookmark_waits(bookmark) if isinstance(bookmark, Mapping) else ""
        if not reason:
            here.append(bookmark)
        elif not set_aside(bookmark):
            waiting.append({**bookmark, EARLIER_KEY: {"reason": reason}})
    return {**case_payload, "bookmarks": here, "earlier_decisions": waiting, "summary": build_case_summary(here)}


def _output_file(outputs: Mapping[str, object], output_name: str, output_root: Path) -> Path:
    raw = outputs.get(output_name)
    if not raw:
        raise FileNotFoundError(f"run output {output_name!r} is not recorded")
    path = Path(str(raw)).expanduser().resolve()
    if not path.is_relative_to(output_root):
        raise PermissionError(f"run output is outside output_dir: {path}")
    return path


def _mark_bookmark(
    mark: Mapping[str, object],
    source_path: Path,
    pointer: str,
    sources: dict[Path, dict[str, object]],
) -> dict[str, object]:
    if source_path not in sources:
        sources[source_path] = load_source_payload(source_path)
    # One payload per mark: two marks on rows of equal content stay two bookmarks.
    holder: dict[str, object] = {"bookmarks": []}
    upsert_bookmark(
        holder,
        source_path=source_path,
        source_payload=sources[source_path],
        source_pointer=pointer,
        bookmark_id=str(mark["citation_id"]),
        tags=list(mark["tags"]),  # type: ignore[arg-type]
        remove_tags=[],
        note=str(mark["note"]),
        review_status=str(mark["status"]),
        include_in_report=bool(mark["include_in_report"]),
    )
    bookmark = holder["bookmarks"][0]  # type: ignore[index]
    bookmark["created_at"] = mark["created_at"] or bookmark["created_at"]
    bookmark["updated_at"] = mark["updated_at"] or bookmark["updated_at"]
    # WHY: the review timestamp is the mark's own UTC time in the case DB; the build time would date
    # the verdict on report day and change the submission manifest digest on every rebuild.
    review = bookmark["review"]  # type: ignore[index]
    review["reviewed_at"] = (str(mark["status_at"]) or None) if review["status"] != "unreviewed" else None
    for entry in bookmark["review_history"]:  # type: ignore[union-attr]
        entry["at"] = mark["status_at"] or bookmark["created_at"]
    return bookmark


def _unresolved_bookmark(mark: Mapping[str, object], match: Mapping[str, object] | None) -> dict[str, object]:
    title = str((match or {}).get("title") or "")
    path = str((match or {}).get("path") or "")
    summary = title or path or f"검토 표시 {mark['citation_id']}"
    status = str(mark["status"])
    return {
        "bookmark_id": str(mark["citation_id"]),
        "created_at": str(mark["created_at"]),
        "updated_at": str(mark["updated_at"]),
        "summary": summary,
        "tags": list(mark["tags"]),  # type: ignore[call-overload]
        "note": str(mark["note"]),
        "review": build_review_state(
            status=status,
            include_in_report=bool(mark["include_in_report"]),
            reviewed_at=str(mark["status_at"]) or None,
        ),
        "review_history": [],
        "reference": {
            "command": "",
            "file": "",
            "pointer": "",
            "root": None,
            "stable_key": str(mark["citation_id"]),
        },
        "snapshot": build_bookmark_snapshot(
            source_path=None,
            source_hash=None,
            source_timestamp=str((match or {}).get("timestamp") or "") or None,
            artifact_key=None,
            summary=summary,
        ),
    }
