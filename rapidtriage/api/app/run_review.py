"""Console review-mark helpers over the run's case DB.

Locator <-> case-DB row resolution lives in :mod:`core.case_db.run_locator`;
this module adds the console's batch-target parsing and the review-board
entries (titles, analysis-row labels).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path

from fastapi import HTTPException

from ...core.artifact_profiles import expand_profile, read_artifact_output_head
from ...core.case_db.constants import ANALYSIS_ROW_TARGET
from ...core.case_db.helpers import (
    TYPE_CONSTANTS_KEY,
    parse_json_object,
    stable_payload_sha256,
)
from ...core.case_db.review import review_target_match, review_target_rows
from ...core.case_db.review_conflict import (
    ACTIVE_MARK_SQL,
    ReviewConflictError,
    history_versions,
)
from ...core.case_db.review_undo import TARGET_CARRIED_KEYS, verdict_undos
from ...core.case_db.review_verdict import verdict_select_sql
from ...core.case_db.run_locator import RunLocatorIndex
from ...core.case_db.schema import artifact_row_data_json
from ...core.review_vocabulary import UNNAMED_REVIEWERS, VERDICT_STATUSES
from ...core.submission import REPORT_MAX_ITEMS, bookmark_in_report, relevant_left_out
from .case_workspace import checked_output_path


def split_batch_targets(
    targets: Iterable[Mapping[str, object]],
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Separate ``{target_type, target_id}`` targets from run-locator targets (expectations kept)."""
    direct: list[dict[str, str]] = []
    located: list[dict[str, str]] = []
    for target in targets:
        if target.get("target_type") and target.get("target_id"):
            entry = {"target_type": str(target["target_type"]), "target_id": str(target["target_id"])}
            for key in TARGET_CARRIED_KEYS:
                if target.get(key) is not None:
                    entry[key] = str(target[key])
            direct.append(entry)
        else:
            located.append({key: str(value) for key, value in target.items() if value is not None})
    return direct, located


def review_conflict_http_error(exc: ReviewConflictError) -> HTTPException:
    """409 with every conflicting target, its current mark and what changed since; nothing was written."""
    return HTTPException(
        status_code=409,
        detail={"code": "review-conflict", "message": str(exc), "conflicts": exc.conflicts},
    )


def analysis_row_entries(output_dir: Path | None, target_ids: Iterable[str]) -> dict[str, dict[str, object]]:
    """Board fields of ``analysis_row`` marks by target id: human ``title``, ``path``, ``target_kind`` ("카빙 결과").

    Rows are read from ``analyses/<id>/rows.jsonl`` of the run output, one
    pass per analysis; a row that can no longer be read keeps a Korean
    fallback title (never the raw ``<analysis_id>/<n>`` id).
    """
    from .analyses import read_analysis_rows
    from .analysis_kinds import analysis_kind_label, analysis_row_title

    wanted: dict[str, set[int]] = {}
    for target_id in target_ids:
        analysis_id, _, index = target_id.partition("/")
        if index.isdigit():
            wanted.setdefault(analysis_id, set()).add(int(index))
    result: dict[str, dict[str, object]] = {}
    for analysis_id, indices in wanted.items():
        state, rows = read_analysis_rows(output_dir, analysis_id, indices) if output_dir is not None else (None, {})
        kind = str((state or {}).get("kind") or "")
        for record_index in indices:
            row = rows.get(record_index)
            key = f"{analysis_id}/{record_index}"
            if state is None or row is None:
                result[key] = {
                    "title": f"분석 결과 행 #{record_index} (읽을 수 없음)",
                    "target_kind": analysis_kind_label(kind) if kind else "분석 결과",
                    "analysis_kind": kind,
                }
                continue
            details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
            result[key] = {
                "title": analysis_row_title(kind, row, record_index),
                "path": str(row.get("path") or details.get("source_path") or ""),
                "preview": "",
                "timestamp": str(details.get("timestamp") or details.get("modified_at") or state.get("finished_at") or ""),
                "target_kind": analysis_kind_label(kind),
                "analysis_kind": kind,
            }
    return result


def mark_id_window(
    connection: sqlite3.Connection, case_id: str, *, after: int, limit: int
) -> tuple[tuple[int, int | None], int | None]:
    """The next page of the case's marks (active or not) by row id: ``((after, upto), next_after)``.

    WHY: a mark's row id never changes, so pages cut by id list each mark exactly once even when it is
    rewritten between two page requests; ``updated_at`` order would move it across the cut.
    """
    ids = connection.execute(
        "SELECT id FROM review_mark WHERE case_id = ? AND id > ? ORDER BY id LIMIT ?", (case_id, after, limit + 1)
    ).fetchall()
    if len(ids) <= limit:
        return (after, None), None
    upto = int(ids[limit - 1][0])
    return (after, upto), upto


def _id_window_sql(id_range: tuple[int, int | None] | None) -> tuple[str, tuple[int, ...]]:
    """SQL filter and parameters of a :func:`mark_id_window` page (no filter without one)."""
    if id_range is None:
        return "", ()
    after, upto = id_range
    if upto is None:
        return " AND id > ?", (after,)
    return " AND id > ? AND id <= ?", (after, upto)


def review_map_entries(
    connection: sqlite3.Connection,
    case_id: str,
    outputs: Mapping[str, object],
    *,
    limit: int,
    output_dir: Path | None = None,
    report: bool = False,
    included_only: bool = False,
    id_range: tuple[int, int | None] | None = None,
) -> tuple[list[dict[str, object]], bool]:
    """Every review mark of the case with its run-output locator (when known).

    Each mark names who last wrote it and when (``reviewer``, ``created_at``, ``updated_at``), who
    set its verdict and when (``status_by``, ``status_at``; P2-1) and its version token (``version``:
    the newest of its ``review_mark_history`` versions, so also how many times it changed; a write
    sends it back as ``expected_version``; F13/F14). ``included_only`` keeps the marks in the report,
    in the same board order. ``id_range`` (:func:`mark_id_window`) lists one page, still in board
    order, each mark with its ``row_id`` so the pages merge into board order.

    Set-based: the page's target rows, locators, version tokens and Z-undo records are read for the
    page's targets only, in id chunks, never one query per mark and never for the whole case. ``preview`` is sent only for a target without a ``title``: the board shows
    the title, so a preview beside it would only add bytes to every page.
    """
    index = RunLocatorIndex(connection, case_id, outputs, output_dir=output_dir)
    included = " AND COALESCE(include_in_report, 0) != 0" if included_only else ""
    window, window_params = _id_window_sql(id_range)
    rows = connection.execute(
        "SELECT citation_id, target_type, target_id, status, tags_json, note, include_in_report, updated_at, "
        f"reviewer, created_at, {verdict_select_sql(connection)}, id "
        f"FROM review_mark WHERE case_id = ? AND {ACTIVE_MARK_SQL}{included}{window} "
        "ORDER BY updated_at DESC, id DESC LIMIT ?",
        (case_id, *window_params, limit + 1),
    ).fetchall()
    truncated = len(rows) > limit
    page = rows[:limit]
    keys = [(str(row[1]), str(row[2])) for row in page]
    index.prefetch(keys)
    by_type: dict[str, list[str]] = {}
    for target_type, target_id in keys:
        by_type.setdefault(target_type, []).append(target_id)
    targets = {
        target_type: review_target_rows(connection, case_id, target_type, ids)
        for target_type, ids in by_type.items()
        if target_type != ANALYSIS_ROW_TARGET
    }
    versions = history_versions(connection, case_id, keys)
    undos = verdict_undos(connection, case_id, keys)
    entries: list[dict[str, object]] = []
    analysis_entries: list[dict[str, object]] = []
    templates = {}
    for row, (target_type, target_id) in zip(page, keys):
        try:
            tags = json.loads(str(row[4] or "[]"))
        except json.JSONDecodeError:
            tags = []
        entry: dict[str, object] = {
            "citation_id": str(row[0]),
            "target_type": target_type,
            "target_id": target_id,
            "status": str(row[3]),
            "tags": [str(tag) for tag in tags] if isinstance(tags, list) else [],
            "note": str(row[5] or ""),
            "include_in_report": bool(row[6]),
            "updated_at": str(row[7] or ""),
            "reviewer": str(row[8] or ""),
            "created_at": str(row[9] or ""),
            "status_by": str(row[10] or ""),
            "status_at": str(row[11] or ""),
            # Listed marks are active, so the token is the newest history version (P3-1).
            "version": versions.get((target_type, target_id), 0),
            "collection": "",
            "kind": "",
            "locator": "",
        }
        if id_range is not None:
            entry["row_id"] = int(row[12])
        # The current verdict came from a Z write: the board says what it undid (re-review P2).
        undo = undos.get((target_type, target_id))
        if undo is not None:
            entry["undo_of"] = undo
        location = index.locate(target_type, target_id)
        if location is not None:
            entry.update(location)
        if target_type == ANALYSIS_ROW_TARGET:
            analysis_entries.append(entry)
            entries.append(entry)
            continue
        record = targets.get(target_type, {}).get(target_id)
        if record is not None:
            data = parse_json_object(artifact_row_data_json(record)) if target_type == "artifact" else None
            match = review_target_match(target_type, record, data)
            entry["title"] = str(match.get("title") or "")
            if not entry["title"]:
                entry["preview"] = str(match.get("preview") or "")
            entry["path"] = str(match.get("path") or "")
            entry["timestamp"] = str(match.get("timestamp") or "")
            entry["target_kind"] = str(match.get("kind") or "")
            metadata = match.get("metadata")
            project = report and bool(entry["tags"])
            if target_type == "file_record" and isinstance(metadata, Mapping):
                if project:
                    entry["report"] = {"size": metadata.get("size_bytes"), "source": {"hashes": metadata.get("source_hashes")}}
                # A file has no event time; the board shows the copy's mtime as such (F12).
                entry["file_modified_at"] = str(metadata.get("modified_at") or "")
            elif data is not None:
                entry["timestamp"] = entry["timestamp"] or str(data.get("timestamp") or "")
                if project:
                    name = "artifacts_" + str(entry["kind"])
                    if data.get("profile_ref") and name not in templates:
                        templates[name] = _report_templates(output_dir, outputs.get(name))
                    entry["report"] = _tag_report(data, templates.get(name, {}))
        entries.append(entry)
    if analysis_entries:
        labels = analysis_row_entries(output_dir, [str(entry["target_id"]) for entry in analysis_entries])
        for entry in analysis_entries:
            entry.update(labels.get(str(entry["target_id"]), {}))
    return entries, truncated


def hidden_mark_versions(
    connection: sqlite3.Connection,
    case_id: str,
    outputs: Mapping[str, object],
    *,
    limit: int,
    output_dir: Path | None = None,
    id_range: tuple[int, int | None] | None = None,
) -> tuple[list[dict[str, object]], bool]:
    """Version tokens of the marks the review map leaves out (cleared, or only an assignment).

    Such a mark is not on the board, but every write to it advanced its version (audit
    2026-11-29 #6/#8): the console needs the token to undo a clear or to change an assignment
    without overwriting a write it never saw.
    """
    index = RunLocatorIndex(connection, case_id, outputs, output_dir=output_dir)
    window, window_params = _id_window_sql(id_range)
    rows = connection.execute(
        "SELECT target_type, target_id "
        f"FROM review_mark WHERE case_id = ? AND NOT {ACTIVE_MARK_SQL}{window} ORDER BY updated_at DESC, id DESC LIMIT ?",
        (case_id, *window_params, limit + 1),
    ).fetchall()
    keys = [(str(row[0]), str(row[1])) for row in rows[:limit]]
    index.prefetch(keys)
    versions = history_versions(connection, case_id, keys)
    entries: list[dict[str, object]] = []
    for target_type, target_id in keys:
        entry: dict[str, object] = {
            "target_type": target_type,
            "target_id": target_id,
            "version": versions.get((target_type, target_id), 0),
            "collection": "",
            "kind": "",
            "locator": "",
        }
        location = index.locate(target_type, target_id)
        if location is not None:
            entry.update(location)
        entries.append(entry)
    return entries, len(rows) > limit


def _tally(
    counts: dict[str, int],
    reviewers: dict[str, int],
    *,
    status: str,
    included: bool,
    decided_by: str,
    count: int,
    bookmark: bool,
) -> None:
    if included:
        counts["included"] += count
        if bookmark:
            counts["included_bookmarks"] += count
    if relevant_left_out(status, included):
        counts["relevant_left_out"] += count
    if status not in VERDICT_STATUSES:
        return
    name = "" if decided_by.strip() in UNNAMED_REVIEWERS else decided_by.strip()
    reviewers[name] = reviewers.get(name, 0) + count
    if not name:
        counts["unnamed"] += count
        if included:
            counts["unnamed_included"] += count


def report_summary(
    connection: sqlite3.Connection | None,
    case_id: str,
    outputs: Mapping[str, object],
    bookmarks: Iterable[Mapping[str, object]],
    *,
    preview: int,
    output_dir: Path | None = None,
) -> dict[str, object]:
    """The 보고 page's checklist, export cap and first ``preview`` report items from one read.

    Tallies cover every active mark and case.json bookmark; only the previewed rows are looked up
    (``review_map_entries`` shape, board order: marks newest first, then bookmarks). The tallies and
    the preview marks come from one SQLite read transaction, so the total, its bookmark share, the
    preview and the cap notice never mix two moments. ``reviewers`` counts the verdicts per person
    who set them (``""``: nobody named), the 검토 panel's 판정자 filter. ``connection`` is None when
    the run has no case DB yet.
    """
    counts = dict.fromkeys(("included", "included_bookmarks", "relevant_left_out", "unnamed", "unnamed_included"), 0)
    marks: list[dict[str, object]] = []
    reviewers: dict[str, int] = {}
    if connection is not None:
        connection.execute("BEGIN")
        try:
            for status, include, status_by, _status_at, count in connection.execute(
                f"SELECT status, include_in_report, {verdict_select_sql(connection)}, COUNT(*) FROM review_mark "
                f"WHERE case_id = ? AND {ACTIVE_MARK_SQL} GROUP BY 1, 2, 3",
                (case_id,),
            ):
                _tally(
                    counts, reviewers, status=str(status), included=bool(include), decided_by=str(status_by or ""),
                    count=int(count), bookmark=False,
                )
            if preview:
                marks, _ = review_map_entries(
                    connection, case_id, outputs, limit=preview, output_dir=output_dir, included_only=True
                )
        finally:
            connection.rollback()
    included_bookmarks: list[dict[str, object]] = []
    for bookmark in bookmarks:
        review = bookmark.get("review")
        review = review if isinstance(review, Mapping) else {}
        included = bookmark_in_report(bookmark)
        _tally(
            counts, reviewers, status=str(review.get("status") or ""), included=included,
            decided_by=str(review.get("reviewer") or ""), count=1, bookmark=True,
        )
        if included and len(marks) + len(included_bookmarks) < preview:
            included_bookmarks.append(dict(bookmark))
    return {
        **counts,
        "reviewers": [{"reviewer": name, "count": count} for name, count in reviewers.items()],
        "max_items": REPORT_MAX_ITEMS,
        "preview": {"marks": marks, "bookmarks": included_bookmarks},
    }


# WHY: Sending full artifact details to the board or its overlays could expose credentials or recovered bodies beyond what the six tagged-report views need.
_MESSAGE = "service message_kind direction sender recipient counterpart conversation_title message_id deleted_state read_state"
_TAG_FIELDS = {
    "chat-message": _MESSAGE,
    "kakaotalk-message": _MESSAGE,
    "phone-link-message": _MESSAGE,
    "mobile-message": _MESSAGE,
    "mobile-call": "contact_name phone_number call_type duration_seconds deleted_state",
    "phone-link-call": "contact_name phone_number call_type duration_seconds deleted_state",
    "browser-history": "user profile url title domain browser visit_count",
    "browser-visit": "user profile url title domain browser visit_count",
    "media-image": "exif_make exif_model exif_datetime_original exif_status gps_latitude gps_longitude gps_timestamp width height",
}


def _report_templates(output_dir: Path | None, path: object) -> Mapping:
    """Once per kind, read only the template in the authorized run output tree."""
    if output_dir and path:
        try:
            resolved = Path(checked_output_path(str(path), label="검토 목록")).resolve()
            if resolved.suffix == ".json" and resolved.is_relative_to(output_dir.resolve()) and resolved.is_file():
                profiles = read_artifact_output_head(resolved).get("artifact_type_profiles")
                if isinstance(profiles, Mapping):
                    return profiles
        except (OSError, ValueError, RuntimeError, HTTPException):
            pass
    return {}


def _tag_report(data: Mapping[str, object], profiles: Mapping) -> dict[str, object]:
    def scalars(obj: object, keys: str) -> dict[str, object]:
        if not isinstance(obj, Mapping):
            return {}
        return {k: obj[k] for k in keys.split() if isinstance(obj.get(k), (str, int, float, bool))}

    # WHY: Only a matching import-time digest ties shared profile values such as image dimensions to this case DB row.
    locator = data.get("source_locator")
    if data.get("profile_ref") and profiles:
        compact = dict(data)
        digest = compact.pop("indexed_row_sha256", None)
        compact.pop("source_locator", None)
        compact.pop(TYPE_CONSTANTS_KEY, None)
        try:
            expanded = expand_profile(compact, profiles, copy_templates=False)
            if stable_payload_sha256(expanded) == digest:
                data = expanded
        except (IndexError, TypeError, ValueError):
            pass
    kind = str(data.get("artifact_type") or "")
    fields = _TAG_FIELDS.get(kind, "")
    details = data.get("details")
    d = details if isinstance(details, Mapping) else {}
    record = data.get("artifact_record")
    origin = record.get("source") if isinstance(record, Mapping) else None
    source = scalars(origin, "source_id source_path offset length")
    if isinstance(origin, Mapping):
        source["hashes"] = scalars(origin.get("hashes"), "sha256")
    summary = scalars(d, fields + " timestamp timestamp_timezone source_table source_row source_row_id source_index "
                      "source_path source_sha256 device_name device_id source_host parser parser_version offset_basis")
    summary["source_hashes"] = scalars(d.get("hashes" if kind == "media-image" else "source_hashes"), "sha256")
    if fields == _MESSAGE and not data.get("profile_ref") and not data.get("details_omitted") and all(
        d.get(key) in (None, False, 0, "", "active", "not-deleted")
        for key in ("recovery", "recovered", "recovery_method", "deleted", "deleted_state", "is_deleted")
    ):
        summary.update(scalars(d, "message_text_preview"))
    return {"details": summary, "source": source, "record": scalars(locator, "output_name row_index"),
            "profile_unverified": bool(data.get("profile_ref"))}
