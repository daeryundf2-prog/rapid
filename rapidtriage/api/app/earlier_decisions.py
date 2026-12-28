"""The list "다시 확인할 이전 판정" of a run: decisions on earlier results that are not attached to the present rows."""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ...core.bookmark_state import bookmark_waits, set_aside
from ...core.case import (
    CaseBookmarkError,
    CaseJsonBusyError,
    case_json_lock,
    load_case_payload,
    save_case_payload,
)
from ...core.case_db import ACTIVE_MARK_SQL, CaseDatabase, CaseDatabaseError
from ...core.case_db.case_memory import list_entries
from ...core.case_db.database.review_marks import write_review_marks
from ...core.case_db.earlier_decisions import (
    CONFIRMED,
    SET_ASIDE,
    earlier_decisions,
    record_answer,
    rows_to_confirm,
)
from ...core.case_db.review import load_review_target_match
from ...core.case_db.run_locator import RunLocatorIndex, canonical_run_case
from ...core.jobs import RunJob, RunJobStore
from ...core.moved_run import evidence_locator
from ...core.review_carryover import not_carried_by_replay
from ...core.review_carryover.resume_bookmarks import (
    confirm_bookmark,
    proposed_places,
    set_bookmark_aside,
)
from ...core.submission import bookmarks_here
from .finished_runs import get_finished_job
from .helpers import (
    default_case_path,
    resolve_request_reviewer,
    served_run_output_dir,
)
from .present_outputs import refuse_other_outputs, run_outputs_id
from .run_review import mark_entry, row_title

NO_ROW_NOW = "지금 결과에 같은 자리의 행이 하나로 정해지지 않아 옮길 수 없습니다. 지금 결과에서 직접 찾아 판정하세요."
MARKED_NOW = "지금 결과의 그 행에 이미 다른 판정이 있어 옮기지 않았습니다."
ORIGINAL_RUN = "재분석하기 전 처리 작업에 있는 판정입니다. 그 작업에서 보고 지금 결과에서 직접 판정하세요."


class EarlierDecisionAnswer(BaseModel):
    """``confirm``: the examiner saw the present row and gives it the earlier decision; ``set-aside``: it stays unattached."""

    answer: Literal["confirm", "set-aside"]
    ids: list[str] = Field(..., min_length=1, max_length=5000)
    outputs_id: str = Field(..., min_length=1)


@dataclass(frozen=True, slots=True)
class _Run:
    job: RunJob
    outputs: Mapping[str, object]
    output_dir: Path
    database: Path
    case_id: str
    case_json: Path

    @classmethod
    def of(cls, store: RunJobStore, run_id: str) -> _Run:
        job = get_finished_job(store, run_id)
        outputs = job.summary.get("outputs")
        database, case_id = canonical_run_case(job.summary, run_id)
        return cls(job, outputs if isinstance(outputs, Mapping) else {}, served_run_output_dir(job), database, case_id, default_case_path(store, run_id))

    def index(self, connection: sqlite3.Connection) -> RunLocatorIndex:
        return RunLocatorIndex(connection, self.case_id, self.outputs, output_dir=self.output_dir)

    def reading(self) -> sqlite3.Connection | None:
        if not self.database.is_file():
            return None
        connection = sqlite3.connect(f"{self.database.as_uri()}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        return connection


def earlier_decision_count(store: RunJobStore, run_id: str) -> int:
    """How many decisions :func:`earlier_decision_list` lists, without looking for the present rows."""
    run = _Run.of(store, run_id)
    count = len(not_carried_by_replay(run.output_dir))
    try:
        connection = run.reading()
        if connection is not None:
            with closing(connection):
                count += len(earlier_decisions(connection, run.case_id, run.index(connection).evidence_source_id))
        return count + (len(_waiting_bookmarks(load_case_payload(run.case_json), run)) if run.case_json.is_file() else 0)
    except (sqlite3.Error, CaseBookmarkError) as exc:
        raise HTTPException(status_code=409, detail=f"케이스 DB나 북마크 파일을 읽을 수 없어 이전 판정을 세지 못했습니다: {exc}") from exc


def earlier_decision_list(store: RunJobStore, run_id: str) -> dict[str, Any]:
    """Every decision that waits: what it says, why it is not attached, and the row at its place now."""
    run = _Run.of(store, run_id)
    entries: list[dict[str, Any]] = []
    try:
        connection = run.reading()
        try:
            if connection is not None:
                entries += _database_entries(connection, run)
            entries += _bookmark_entries(connection, run)
        finally:
            if connection is not None:
                connection.close()
    except sqlite3.Error as exc:
        raise HTTPException(status_code=409, detail=f"케이스 DB를 읽을 수 없어 이전 판정 목록을 만들지 못했습니다: {exc}") from exc
    entries += [
        {**_entry(f"original:{item['bookmark_id']}", "original", item), "why_no_row": ORIGINAL_RUN} for item in not_carried_by_replay(run.output_dir)
    ]
    return {
        "command": "run.earlier-decisions",
        "run_id": run_id,
        "outputs_id": run_outputs_id(run.job),
        "total": len(entries),
        "in_report": sum(bool(entry["include_in_report"]) for entry in entries),
        "by_reason": [{"reason": reason, "count": count} for reason, count in Counter(entry["reason"] for entry in entries).most_common()],
        "entries": entries,
    }


def _entry(entry_id: str, source: str, bookmark: Mapping[str, Any]) -> dict[str, Any]:
    review, snapshot = bookmark.get("review") or {}, bookmark.get("snapshot") or {}
    return {
        "id": entry_id, "source": source, "reason": bookmark_waits(bookmark), "title": str(bookmark.get("summary") or ""),
        "path": str(snapshot.get("path") or ""), "status": str(review.get("status") or ""), "tags": list(bookmark.get("tags") or []),
        "note": str(bookmark.get("note") or ""), "include_in_report": bool(review.get("include_in_report")), "reviewer": "",
        "updated_at": str(bookmark.get("updated_at") or ""), "row_now": None, "why_no_row": NO_ROW_NOW,
    }


def _database_entries(connection: sqlite3.Connection, run: _Run) -> list[dict[str, Any]]:
    index = run.index(connection)
    decisions = earlier_decisions(connection, run.case_id, index.evidence_source_id)
    if not decisions:
        return []
    proposed = rows_to_confirm(connection, decisions)
    notes: dict[tuple[str, str], list[str]] = {}
    for note in list_entries(connection, run.case_id, states=("active", "done")):
        for cited in note["sources"]:  # type: ignore[union-attr]
            notes.setdefault((str(cited["target_type"]), str(cited["target_id"])), []).append(str(note["text"]))
    entries = []
    for item in decisions:
        target = (item.target_type, item.target_id)
        mark = connection.execute(
            "SELECT citation_id, target_type, target_id, status, tags_json, note, include_in_report, updated_at, reviewer, created_at, "
            f"'', '', 0 FROM review_mark WHERE case_id = ? AND target_type = ? AND target_id = ? AND {ACTIVE_MARK_SQL}",
            (run.case_id, *target),
        ).fetchone() if not item.notes_only else None
        shown = mark_entry(mark) if mark is not None else {"status": "", "tags": [], "note": "", "include_in_report": False, "reviewer": "", "updated_at": ""}
        match = load_review_target_match(connection, run.case_id, target_type=target[0], target_id=target[1]) or {}
        new_id = proposed.get(target)
        location = index.locate(target[0], index.links.named(target[0], new_id)) if new_id is not None else None
        entries.append({
            "id": f"{target[0]}:{target[1]}", "source": "mark" if mark is not None else "memo", "reason": item.reason,
            "title": row_title({"title": match.get("title") or "", "path": match.get("path") or ""}, {}), "path": str(match.get("path") or ""),
            **{key: shown[key] for key in ("status", "tags", "note", "include_in_report", "reviewer", "updated_at")},
            "memos": notes.get(target, []), "row_now": location, "why_no_row": "" if location is not None else NO_ROW_NOW,
        })
    return entries


def _waiting_bookmarks(payload: Mapping[str, Any], run: _Run) -> list[dict[str, Any]]:
    """The bookmarks of the case JSON that wait, each with its files where they are now."""
    here = bookmarks_here(payload, evidence_locator(run.job.summary))
    return [item for item in here.get("bookmarks") or [] if isinstance(item, dict) and bookmark_waits(item) and not set_aside(item)]  # type: ignore[union-attr]


def _bookmark_entries(connection: sqlite3.Connection | None, run: _Run) -> list[dict[str, Any]]:
    if not run.case_json.is_file():
        return []
    try:
        waiting = _waiting_bookmarks(load_case_payload(run.case_json), run)
    except CaseBookmarkError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not waiting:
        return []
    index = run.index(connection) if connection is not None else None
    present = index.evidence_source_id if index is not None else None
    places: list[tuple[str, str] | None] = [None] * len(waiting)
    if connection is not None and present is not None:
        places = proposed_places(connection, run.output_dir, run.outputs, run.case_id, waiting, present=present)
    entries = []
    for bookmark, place in zip(waiting, places, strict=True):
        entry = _entry(f"bookmark:{bookmark.get('bookmark_id')}", "bookmark", bookmark)
        if place is not None:
            name, pointer = place
            kind = name.removeprefix("artifacts_") if name.startswith("artifacts_") else ""
            entry.update(row_now={"collection": "artifacts" if kind else name, "kind": kind, "locator": pointer}, why_no_row="")
        entries.append(entry)
    return entries


def answer_earlier_decisions(
    store: RunJobStore, run_id: str, request: EarlierDecisionAnswer, open_database: Callable[[str | Path], CaseDatabase]
) -> dict[str, Any]:
    """Apply one answer to the named entries; those that cannot take it are in ``refused`` with the reason."""
    run = _Run.of(store, run_id)
    refuse_other_outputs(run.job, request.outputs_id)
    actor = resolve_request_reviewer(None) or "local-user"
    confirm = request.answer == "confirm"
    asked = list(dict.fromkeys(request.ids))
    bookmarks = {entry_id.removeprefix("bookmark:") for entry_id in asked if entry_id.startswith("bookmark:")}
    rows = [entry_id for entry_id in asked if not entry_id.startswith(("bookmark:", "original:"))]
    refused = [{"id": entry_id, "reason": ORIGINAL_RUN} for entry_id in asked if entry_id.startswith("original:")]
    try:
        if rows:
            refused += _answer_rows(open_database(str(run.database)), run, set(rows), confirm=confirm, actor=actor)
        if bookmarks:
            refused += _answer_bookmarks(run, bookmarks, confirm=confirm, actor=actor)
    except CaseJsonBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (CaseDatabaseError, CaseBookmarkError, OSError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"command": "run.earlier-decisions-answer", "run_id": run_id, "answer": request.answer, "answered": len(asked) - len(refused), "refused": refused}


def _answer_rows(database: CaseDatabase, run: _Run, wanted: set[str], *, confirm: bool, actor: str) -> list[dict[str, str]]:
    refused: list[dict[str, str]] = []
    with database.write_transaction() as connection:
        index = run.index(connection)
        decisions = [item for item in earlier_decisions(connection, run.case_id, index.evidence_source_id) if f"{item.target_type}:{item.target_id}" in wanted]
        proposed = rows_to_confirm(connection, decisions) if confirm else {}
        for item in decisions:
            target = (item.target_type, item.target_id)
            row_id = index.links.named(target[0], proposed[target]) if target in proposed else ""
            if confirm:
                problem = NO_ROW_NOW if not row_id else "" if item.notes_only else _confirm_row(connection, run.case_id, target, row_id, actor)
                if problem:
                    refused.append({"id": ":".join(target), "reason": problem})
                    continue
            record_answer(connection, run.case_id, target, CONFIRMED if confirm else SET_ASIDE, row_id=row_id, actor=actor)
    return refused


def _confirm_row(connection: sqlite3.Connection, case_id: str, target: tuple[str, str], row_id: str, actor: str) -> str:
    """Give the present row the same decision; the reason when it has one already."""
    marks = f"SELECT * FROM review_mark WHERE case_id = ? AND target_type = ? AND target_id = ? AND {ACTIVE_MARK_SQL}"
    earlier = connection.execute(marks, (case_id, *target)).fetchone()
    if connection.execute(marks, (case_id, target[0], row_id)).fetchone() is not None:
        return MARKED_NOW
    said = mark_entry([earlier[name] for name in ("citation_id", "target_type", "target_id", "status", "tags_json", "note", "include_in_report", "updated_at", "reviewer", "created_at")] + ["", "", 0])
    write_review_marks(
        connection, case_id, [{"target_type": target[0], "target_id": row_id}],
        status=str(earlier["status"]), verification_status=str(earlier["verification_status"] or "unverified"), tags=said["tags"], add_tags=None,  # type: ignore[arg-type]
        note=str(earlier["note"] or ""), include_in_report=bool(earlier["include_in_report"]), reviewer=actor,
        assignee=str(earlier["assignee"] or ""), priority=str(earlier["priority"] or "normal"), due_at=str(earlier["due_at"] or ""),
    )
    return ""


def _answer_bookmarks(run: _Run, wanted: set[str], *, confirm: bool, actor: str) -> list[dict[str, str]]:
    refused: list[dict[str, str]] = []
    connection = run.reading()
    try:
        present = run.index(connection).evidence_source_id if connection is not None else None
        with case_json_lock(run.case_json):
            payload = load_case_payload(run.case_json)
            waiting = {str(item.get("bookmark_id")): bookmark_waits(item) for item in _waiting_bookmarks(payload, run)}
            for bookmark in payload["bookmarks"]:  # type: ignore[union-attr]
                bookmark_id = str(bookmark.get("bookmark_id"))
                if bookmark_id not in wanted or bookmark_id not in waiting:
                    continue
                if not confirm:
                    set_bookmark_aside(bookmark, waiting[bookmark_id], actor=actor)
                elif connection is None or present is None or not confirm_bookmark(connection, run.output_dir, run.outputs, run.case_id, bookmark, present=present, actor=actor):
                    refused.append({"id": f"bookmark:{bookmark_id}", "reason": NO_ROW_NOW})
            save_case_payload(run.case_json, payload)
    finally:
        if connection is not None:
            connection.close()
    return refused


def register_earlier_decision_routes(router: APIRouter, store: RunJobStore, open_database: Callable[[str | Path], CaseDatabase]) -> None:
    @router.get("/api/runs/{run_id}/earlier-decisions")
    def get_earlier_decisions(run_id: str) -> dict[str, Any]:
        """Verdicts, notes and bookmarks on earlier results that are not proven to be on this evidence."""
        return earlier_decision_list(store, run_id)

    @router.post("/api/runs/{run_id}/earlier-decisions")
    def post_earlier_decisions(run_id: str, request: EarlierDecisionAnswer) -> dict[str, Any]:
        """The examiner's answer: put the decision on the present row, or leave it unattached. Nothing is deleted."""
        return answer_earlier_decisions(store, run_id, request, open_database)
