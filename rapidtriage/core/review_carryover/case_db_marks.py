"""Carrying case database marks to a re-analysed run."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path

from ..case_db import CaseDatabase, CaseDatabaseError
from ..case_db.earlier_decisions import EarlierDecision, original_decisions
from ..case_db.review_conflict import ACTIVE_MARK_SQL
from ..case_db.review_verdict import CarriedReviewOrigin, verdict_select_sql
from ..case_db.run_locator import RunLocatorIndex, location_source
from ..run.persist import CASE_DB_FILE_NAME, run_case_id
from ..sqlite_files import sqlite_file_uri
from .matching import _find_row, _matches_indexed_artifact
from .original_run import _open_read_only
from .rows import _Rows


def _carry_case_db_marks(
    original: _Rows,
    replay: _Rows,
    original_outputs: Mapping[str, object],
    replay_outputs: Mapping[str, object],
    replay_output: Path,
    unproven: str = "",
) -> list[dict[str, object]]:
    database_path = original.output_dir / CASE_DB_FILE_NAME
    if not database_path.is_file():
        return []
    # WHY: like the notes, the review verdicts are read from a folder the replay cannot write
    # (_open_read_only), and a SQLite DB that still cannot be read is reported, not taken for a run without marks.
    try:
        source = _open_read_only(database_path)
    except sqlite3.Error as exc:
        return [{"citation_id": "", "carried": False, "reason": f"case-db-marks-unreadable: {exc}"}]
    source.row_factory = sqlite3.Row
    translated = {name: str(original.local(str(raw))) for name, raw in original_outputs.items() if raw}
    entries: list[dict[str, object]] = []
    try:
        try:
            rows = source.execute(
                "SELECT case_id, citation_id, target_type, target_id, status, verification_status, tags_json, note, "
                f"include_in_report, reviewer, assignee, priority, due_at, updated_at, {verdict_select_sql(source)} "
                f"FROM review_mark WHERE {ACTIVE_MARK_SQL} ORDER BY id"
            ).fetchall()
        except sqlite3.Error as exc:
            return [{"citation_id": "", "carried": False, "reason": f"case-db-marks-unreadable: {exc}"}]
        if not rows:
            return []
        replay_db = replay_output / CASE_DB_FILE_NAME
        replay_case = run_case_id(replay_output)
        target_db = CaseDatabase(replay_db) if replay_db.is_file() else None
        replay_connection = sqlite3.connect(sqlite_file_uri(replay_db), uri=True) if target_db else None
        if replay_connection is not None:
            replay_connection.row_factory = sqlite3.Row
        indexes: dict[str, RunLocatorIndex] = {}
        left_behind: dict[str, dict[tuple[str, str], EarlierDecision | str]] = {}
        try:
            replay_index = (
                RunLocatorIndex(replay_connection, replay_case, replay_outputs, output_dir=replay_output, compares_rows=True)
                if replay_connection is not None
                else None
            )
            for row in rows:
                case_id, citation_id, target_type, target_id = (str(value) for value in row[:4])
                entry: dict[str, object] = {
                    "case_id": case_id,
                    "citation_id": citation_id,
                    "target_type": target_type,
                    "target_id": target_id,
                    "status": str(row[4] or ""),
                    "note": str(row[7] or ""),
                    "include_in_report": bool(row[8]),
                    "carried": False,
                }
                if case_id not in indexes:
                    indexes[case_id] = RunLocatorIndex(source, case_id, translated, output_dir=original.output_dir, compares_rows=True)
                    left_behind[case_id] = original_decisions(source, case_id, indexes[case_id].evidence_source_id)
                waits = left_behind[case_id].get((target_type, target_id))
                if waits is not None and (isinstance(waits, str) or waits.notes_only):
                    # WHY: provenance: a confirmed verdict was written to the present row, too, and is carried from there.
                    continue
                entries.append(entry)
                if waits is not None or unproven:
                    entry["reason"] = waits.reason if waits is not None else unproven
                    continue
                location = indexes[case_id].locate(target_type, target_id)
                cited = location_source(location) if location is not None else None
                if cited is None:
                    entry["reason"] = "original-row-not-citable"
                    continue
                output_name, pointer = cited
                entry["locator"] = dict(location or {})
                if replay_index is None or target_db is None:
                    entry["reason"] = "replay-case-db-missing"
                    continue
                if output_name not in translated or output_name not in replay_outputs:
                    entry["reason"] = f"output-missing: {output_name}"
                    continue
                if location["collection"] == "artifacts" and not _matches_indexed_artifact(
                    source, indexes[case_id].links.current(target_type, target_id), original, Path(translated[output_name]), pointer,
                ):
                    entry["reason"] = "original-case-db-row-stale"
                    continue
                new_pointer, how = _find_row(
                    original, replay, Path(translated[output_name]), Path(str(replay_outputs[output_name])), pointer
                )
                if new_pointer is None:
                    entry["reason"] = how
                    continue
                resolved = replay_index.resolve(str(location["collection"]), new_pointer, str(location.get("kind") or ""))
                if resolved is None:
                    entry["reason"] = "replay-row-not-in-case-db"
                    continue
                if location["collection"] == "artifacts" and not _matches_indexed_artifact(
                    replay_connection, replay_index.links.current(*resolved), replay, Path(str(replay_outputs[output_name])), new_pointer,
                ):
                    entry["reason"] = "replay-case-db-row-stale"
                    continue
                try:
                    tags = json.loads(str(row[6] or "[]"))
                except json.JSONDecodeError:
                    tags = []
                try:
                    target_db.mark_review(
                        case_id=replay_case,
                        target_type=resolved[0],
                        target_id=resolved[1],
                        status=str(row[4] or "unreviewed"),
                        verification_status=str(row[5] or "unverified"),
                        tags=[str(tag) for tag in tags] if isinstance(tags, list) else [],
                        note=str(row[7] or ""),
                        include_in_report=bool(row[8]),
                        reviewer=str(row[9] or ""),
                        assignee=str(row[10] or ""),
                        priority=str(row[11] or "normal"),
                        due_at=str(row[12] or ""),
                        carry_origin=CarriedReviewOrigin(
                            case_id=case_id, citation_id=citation_id, updated_at=str(row["updated_at"] or ""),
                            status_by=str(row["status_by"] or ""), status_at=str(row["status_at"] or ""),
                        ),
                    )
                except CaseDatabaseError as exc:
                    entry["reason"] = f"replay-mark-failed: {exc}"
                    continue
                entry.update(carried=True, match=how, replay_locator=new_pointer, replay_case_id=replay_case)
        finally:
            if replay_connection is not None:
                replay_connection.close()
    finally:
        source.close()
    return entries
