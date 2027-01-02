"""Console review-mark helpers over the run's case DB.

Locator <-> case-DB row resolution lives in :mod:`core.case_db.run_locator`;
this module adds the console's batch-target parsing and the review-board
entries (titles, analysis-row labels).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from fastapi import HTTPException

from ...core.artifact_profiles import expand_profile, read_artifact_output_head
from ...core.case_db.constants import ANALYSIS_ROW_TARGET
from ...core.case_db.earlier_decisions import earlier_targets
from ...core.case_db.helpers import (
    SHARED_DETAILS_KEY,
    parse_json_object,
    stable_payload_sha256,
)
from ...core.case_db.review import load_review_target_match
from ...core.case_db.review_conflict import (
    ACTIVE_MARK_SQL,
    ReviewConflictError,
)
from ...core.case_db.review_undo import TARGET_CARRIED_KEYS, verdict_undo
from ...core.case_db.review_verdict import verdict_select_sql
from ...core.case_db.run_locator import RunLocatorIndex
from ...core.case_db.schema import artifact_data_select_sql, artifact_row_data_json
from ...core.emptied_results import EMPTIED_NAME, is_row
from ...core.report_evidence import file_name
from ...core.report_items import record_heading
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


def mark_entry(row: Sequence[object]) -> dict[str, object]:
    """One ``review_mark`` row as the board lists it, before its locator is known."""
    try:
        tags = json.loads(str(row[4] or "[]"))
    except json.JSONDecodeError:
        tags = []
    return {
        "citation_id": str(row[0]),
        "target_type": str(row[1]),
        "target_id": str(row[2]),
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
        "change_count": int(row[12] or 0),
        "version": int(row[12] or 0),
        "collection": "",
        "kind": "",
        "locator": "",
    }


def row_title(entry: Mapping[str, object], data: Mapping[str, object]) -> str:
    """The stored title of an artifact without its type code; a stored path is shortened, so its file is named instead."""
    text = str(entry["title"]).removeprefix(str(data.get("artifact_type") or "")).lstrip(": ")
    if "\\" in text or "/" in text:
        return file_name(entry["path"]) or text
    return f"이벤트 {text}" if text[:1].isdigit() else text or str(entry["title"])


def review_map_entries(
    connection: sqlite3.Connection,
    case_id: str,
    outputs: Mapping[str, object],
    *,
    limit: int,
    output_dir: Path | None = None,
    report: bool = False,
    index: RunLocatorIndex | None = None,
) -> tuple[list[dict[str, object]], bool]:
    """Every review mark of the case with its run-output locator (when known).

    Each mark names who last wrote it and when (``reviewer``, ``created_at``, ``updated_at``), who
    set its verdict and when (``status_by``, ``status_at``; P2-1), how many times it changed
    (``change_count``, its ``review_mark_history`` versions; F13) and its version token
    (``version``: a write sends it back as ``expected_version``; F14).
    """
    index = index or RunLocatorIndex(connection, case_id, outputs, output_dir=output_dir)
    # WHY: evidence: a mark on earlier results is listed apart (GET /api/runs/{id}/earlier-decisions), never on the board.
    apart = json.dumps([f"{kind}:{row_id}" for kind, row_id in earlier_targets(connection, case_id, index.evidence_source_id)])
    rows = connection.execute(
        "SELECT citation_id, target_type, target_id, status, tags_json, note, include_in_report, updated_at, "
        f"reviewer, created_at, {verdict_select_sql(connection)}, "
        "(SELECT COALESCE(MAX(h.version), 0) FROM review_mark_history h WHERE h.case_id = review_mark.case_id "
        "AND h.target_type = review_mark.target_type AND h.target_id = review_mark.target_id) "
        f"FROM review_mark WHERE case_id = ? AND {ACTIVE_MARK_SQL} "
        "AND target_type || ':' || target_id NOT IN (SELECT value FROM json_each(?)) ORDER BY updated_at DESC, id DESC LIMIT ?",
        (case_id, apart, limit + 1),
    ).fetchall()
    truncated = len(rows) > limit
    entries: list[dict[str, object]] = []
    analysis_entries: list[dict[str, object]] = []
    artifact_columns: str | None = None
    templates = {}
    for row in rows[:limit]:
        entry = mark_entry(row)
        target_type, target_id = str(row[1]), str(row[2])
        # The current verdict came from a Z write: the board says what it undid (re-review P2).
        undo = verdict_undo(connection, case_id, target_type, target_id)
        if undo is not None:
            entry["undo_of"] = undo
        location = index.locate(target_type, target_id)
        if location is not None:
            entry.update(location)
        if target_type == ANALYSIS_ROW_TARGET:
            analysis_entries.append(entry)
            entries.append(entry)
            continue
        match = load_review_target_match(connection, case_id, target_type=target_type, target_id=target_id)
        if match is not None:
            entry["title"] = str(match.get("title") or "")
            entry["path"] = str(match.get("path") or "")
            entry["preview"] = str(match.get("preview") or "")
            entry["timestamp"] = str(match.get("timestamp") or "")
            entry["target_kind"] = str(match.get("kind") or "")
            metadata = match.get("metadata")
            project = report and bool(entry["tags"])
            if target_type == "file_record" and isinstance(metadata, Mapping):
                if project:
                    entry["report"] = {"size": metadata.get("size_bytes"), "source": {"hashes": metadata.get("source_hashes")}}
                # A file has no event time; the board shows the copy's mtime as such (F12).
                entry["file_modified_at"] = str(metadata.get("modified_at") or "")
            elif target_type == "artifact" and target_id.isdigit():
                if artifact_columns is None:
                    artifact_columns = artifact_data_select_sql(connection)
                record = connection.execute(
                    f"SELECT {artifact_columns} FROM artifact WHERE case_id = ? AND id = ?", (case_id, int(target_id))
                ).fetchone()
                if record is not None:
                    data = parse_json_object(artifact_row_data_json(record))
                    title, time = record_heading(data, str(entry["kind"]))
                    entry["title"] = title or row_title(entry, data)
                    entry["timestamp"] = entry["timestamp"] or str(data.get("timestamp") or "") or time
                    if project:
                        name = "artifacts_" + str(entry["kind"])
                        if data.get("profile_ref") and name not in templates:
                            templates[name] = _report_templates(output_dir, outputs.get(name))
                        entry["report"] = _tag_report(data, templates.get(name, {}), output_dir)
        entries.append(entry)
    if analysis_entries:
        labels = analysis_row_entries(output_dir, [str(entry["target_id"]) for entry in analysis_entries])
        for entry in analysis_entries:
            entry.update(labels.get(str(entry["target_id"]), {}))
    return entries, truncated


def hidden_mark_versions(
    connection: sqlite3.Connection, case_id: str, *, limit: int, index: RunLocatorIndex
) -> tuple[list[dict[str, object]], bool]:
    """Version tokens of the marks the review map leaves out (cleared, or only an assignment).

    Such a mark is not on the board, but every write to it advanced its version (audit
    2026-11-29 #6/#8): the console needs the token to undo a clear or to change an assignment
    without overwriting a write it never saw.
    """
    rows = connection.execute(
        "SELECT target_type, target_id, "
        "(SELECT COALESCE(MAX(h.version), 0) FROM review_mark_history h WHERE h.case_id = review_mark.case_id "
        "AND h.target_type = review_mark.target_type AND h.target_id = review_mark.target_id) "
        f"FROM review_mark WHERE case_id = ? AND NOT {ACTIVE_MARK_SQL} ORDER BY updated_at DESC, id DESC LIMIT ?",
        (case_id, limit + 1),
    ).fetchall()
    entries: list[dict[str, object]] = []
    for row in rows[:limit]:
        target_type, target_id = str(row[0]), str(row[1])
        entry: dict[str, object] = {
            "target_type": target_type,
            "target_id": target_id,
            "version": int(row[2] or 0),
            "collection": "",
            "kind": "",
            "locator": "",
        }
        location = index.locate(target_type, target_id)
        if location is not None:
            entry.update(location)
        entries.append(entry)
    return entries, len(rows) > limit


# WHY: Sending full artifact details to the board or its overlays could expose credentials or recovered bodies beyond what the six tagged-report views need.
_MESSAGE = "service message_kind direction sender recipient counterpart conversation_title message_id deleted_state read_state"
_TAG_FIELDS = {
    "chat-message": _MESSAGE,
    "kakaotalk-message": _MESSAGE,
    "phone-link-message": _MESSAGE,
    "mobile-message": _MESSAGE,
    "mobile-call": "contact_name phone_number call_type duration_seconds deleted_state",
    "mobile-contact": "contact_name phone_number email organization deleted_state",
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


def _tag_report(data: Mapping[str, object], profiles: Mapping, output_dir: Path | None) -> dict[str, object]:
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
        compact.pop(SHARED_DETAILS_KEY, None)
        try:
            expanded = expand_profile(compact, profiles, copy_templates=False)
            now = stable_payload_sha256(expanded)
            if now == digest or output_dir is not None and is_row(output_dir / EMPTIED_NAME, now, digest):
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
        d.get(key) in (None, False, 0, "", "active", "live", "not-deleted")
        for key in ("recovery", "recovered", "recovery_method", "deleted", "deleted_state", "is_deleted")
    ):
        summary.update(scalars(d, "message_text_preview"))
    return {"details": summary, "source": source, "record": scalars(locator, "output_name row_index"),
            "profile_unverified": bool(data.get("profile_ref"))}
