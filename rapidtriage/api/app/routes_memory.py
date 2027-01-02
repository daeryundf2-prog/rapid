"""Case-memory routes of the action API (docs/ai-action-api.md, "케이스 메모").

* ``GET  /api/runs/{run_id}/memory/brief`` -- the session-start brief (token budget, stable id).
* ``GET  /api/runs/{run_id}/memory`` -- search (trigram FTS; 1-2 characters: substring).
* ``GET  /api/runs/{run_id}/memory/{citation_id}`` -- one entry; ``verify`` re-reads its rows.
* ``POST /api/runs/{run_id}/memory`` -- write entries (applied at once: no verdict changes, and
  every entry can be withdrawn, never deleted).
* ``POST /api/runs/{run_id}/memory/{citation_id}/withdraw|done|reopen``.
* ``GET  /api/cases/{case_id}/memory`` -- the workspace case's linked runs merged, read-only.

Entries live in the run's canonical case DB (``core.case_db.case_memory``), created on the first
write like the first mark. The author is decided as for marks (``actor_reviewer``: an ``agent:``
token wins, a person's token running an agent records ``agent:<name>@<person>``).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager, nullcontext
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from ...core.case_db import CaseDatabase, CaseDatabaseError
from ...core.case_db.case_memory import (
    BRIEF_DEFAULT_TOKENS,
    BRIEF_MAX_TOKENS,
    BRIEF_MIN_TOKENS,
    MEMORY_KINDS,
    MEMORY_STATES,
    SEARCH_LIMIT_MAX,
    CaseMemoryError,
    MemoryDraft,
    build_brief,
    check_entry_count,
    clean_reason,
    clean_session_ref,
    close_entry,
    get_entry,
    integrity_warnings,
    list_entries,
    search_entries,
    validate_draft,
    write_entries,
)
from ...core.case_db.earlier_decisions import not_attached
from ...core.case_db.run_locator import RunLocatorIndex, canonical_run_case
from ...core.jobs import (
    UNCONFINED_IMPORT_MESSAGE,
    RunControlConflict,
    RunJobStore,
    is_unconfined_import,
)
from .case_workspace import CaseWorkspace
from .finished_runs import get_finished_job
from .helpers import get_job, run_output_dir_or_none
from .memory_sources import RunRows, check_source, memory_sources
from .models import RunCaseDbEnsureRequest
from .present_outputs import OUTPUTS_CHANGED, refuse_other_outputs
from .routes_actions import (
    ActionActor,
    _endpoint,
    actor_reviewer,
    check_run_targets,
    memory_http_error,
)
from .routes_case_db import resolve_run_locator_targets


class MemorySourceIn(BaseModel):
    collection: str = Field(..., min_length=1)
    kind: str = ""
    locator: str = Field(..., min_length=1)


class MemoryEntryIn(BaseModel):
    kind: str
    text: str
    claim_level: str | None = None
    sources: list[MemorySourceIn] = Field(default_factory=list)
    valid_from: str | None = None
    valid_to: str | None = None
    supersedes: str | None = None


class MemoryWriteRequest(BaseModel):
    entries: list[MemoryEntryIn]
    actor: ActionActor = Field(default_factory=ActionActor)
    session_ref: str | None = None
    # WHY: provenance: the sources are places in output files; ``outputs_id`` says which files the caller read them from.
    outputs_id: str | None = None


class MemoryCloseRequest(BaseModel):
    reason: str | None = None
    note: str | None = None
    actor: ActionActor = Field(default_factory=ActionActor)


def _state_filter(state: str) -> tuple[str, ...]:
    if state == "all":
        return ()
    states = tuple(part.strip() for part in state.split(",") if part.strip())
    if not states or any(item not in MEMORY_STATES for item in states):
        raise HTTPException(status_code=422, detail="state는 active, superseded, withdrawn, done, all 중에서 고르세요.")
    return states


def _kind_filter(kind: str | None) -> tuple[str, ...]:
    kinds = tuple(part.strip() for part in (kind or "").split(",") if part.strip())
    if (kind is not None and not kinds) or any(item not in MEMORY_KINDS for item in kinds):
        raise HTTPException(status_code=422, detail="kind는 fact, decision, open_item, hypothesis 중에서 고르세요.")
    return kinds


@contextmanager
def _read_only(database_path: Path) -> Iterator[sqlite3.Connection | None]:
    """A read-only connection to the run's case DB, ``None`` when there is none yet."""
    if not database_path.is_file():
        yield None
        return
    try:
        connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise HTTPException(status_code=400, detail=f"케이스 DB를 열 수 없습니다: {exc}") from exc
    connection.row_factory = sqlite3.Row
    try:
        yield connection
    except sqlite3.Error as exc:
        raise HTTPException(status_code=400, detail=f"케이스 DB를 읽을 수 없습니다: {exc}") from exc
    finally:
        connection.close()


def _outputs_of(summary: Mapping[str, object]) -> dict[str, object]:
    outputs = summary.get("outputs")
    return outputs if isinstance(outputs, dict) else {}


def close_memory_entry(store: RunJobStore, run_id: str, citation_id: str, request: MemoryCloseRequest, action: str) -> dict[str, object]:
    actor = actor_reviewer(request.actor)
    summary = get_finished_job(store, run_id).summary
    database_path, case_id = canonical_run_case(summary, run_id)
    if not database_path.is_file():
        raise HTTPException(status_code=404, detail=f"메모 항목을 찾을 수 없습니다: {citation_id}")
    try:
        reason = clean_reason(request.reason if action == "withdraw" else (request.note or request.reason))
        with CaseDatabase(database_path).write_transaction() as connection:
            entry = close_entry(connection, case_id, citation_id, action=action, actor=actor, reason=reason)
    except CaseMemoryError as exc:
        raise memory_http_error(exc) from exc
    except CaseDatabaseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"command": f"memory.{action}", "run_id": run_id, "case_id": case_id, **entry}


def read_memory_entry(store: RunJobStore, run_id: str, citation_id: str, *, verify: bool) -> dict[str, object]:
    """One entry; ``verify`` re-reads its source rows and checks its stored hashes."""
    summary = get_finished_job(store, run_id).summary
    database_path, case_id = canonical_run_case(summary, run_id)
    with _read_only(database_path) as connection:
        if connection is None:
            raise HTTPException(status_code=404, detail=f"메모 항목을 찾을 수 없습니다: {citation_id}")
        try:
            entry = get_entry(connection, case_id, citation_id)
            tampered = integrity_warnings(connection, case_id, citation_id) if verify else []
            apart = not_attached(connection, case_id) if verify else set()
        except CaseMemoryError as exc:
            raise memory_http_error(exc) from exc
    payload: dict[str, object] = {"command": "memory.get", "run_id": run_id, "case_id": case_id, **entry}
    if verify:
        rows = RunRows(store, run_id, run_output_dir_or_none(get_job(store, run_id)))
        warnings: list[dict[str, object]] = [{"type": item["type"]} for item in tampered]
        for source in entry["sources"]:  # type: ignore[union-attr]
            source["row_check"] = check_source(rows, source)
            if source["row_check"]["status"] != "ok":
                warnings.append({"locator": source["locator"], "type": source["row_check"]["status"]})
            if (source["target_type"], source["target_id"]) in apart:
                warnings.append({"locator": source["locator"], "type": "earlier-results"})
            if source["verdict_changed"]:
                warnings.append(
                    {"locator": source["locator"], "type": "verdict-changed", "was": source["verdict_status"] or "unreviewed",
                     "now": source["verdict_now"]["status"], "by": source["verdict_now"]["by"], "at": source["verdict_now"]["at"]}
                )
        payload["verify"] = {"ok": not warnings, "checked": len(entry["sources"]), "warnings": warnings}  # type: ignore[arg-type]
    return payload


def write_memory(
    store: RunJobStore,
    ensure_case_db: Callable[[str, RunCaseDbEnsureRequest], dict[str, object]],
    run_id: str,
    request: MemoryWriteRequest,
) -> dict[str, object]:
    """Validate the entries, resolve and hash their source rows, and write them in one transaction."""
    author = actor_reviewer(request.actor)
    refuse_other_outputs(get_finished_job(store, run_id), request.outputs_id)
    try:
        check_entry_count(len(request.entries))
        session_ref = clean_session_ref(request.session_ref)
        checked = []
        for item in request.entries:
            kind, text, claim_level, valid_from, valid_to = validate_draft(
                kind=item.kind, text=item.text, claim_level=item.claim_level, source_count=len(item.sources),
                valid_from=item.valid_from, valid_to=item.valid_to,
            )
            checked.append(
                MemoryDraft(kind=kind, text=text, claim_level=claim_level, valid_from=valid_from, valid_to=valid_to,
                            supersedes=(item.supersedes or "").strip())
            )
    except CaseMemoryError as exc:
        raise memory_http_error(exc) from exc
    located = [[source.model_dump() for source in item.sources] for item in request.entries]
    # WHY: the rows a mark would refuse are refused here too (same status and wording), before the case DB schema exists.
    check_run_targets(store, run_id, [source for sources in located for source in sources])
    summary = get_finished_job(store, run_id).summary
    handle = ensure_case_db(run_id, RunCaseDbEnsureRequest())
    database = CaseDatabase(Path(str(handle["database"])))
    case_id = str(handle["case_id"])
    try:
        with database.connect() as connection:
            index = RunLocatorIndex(connection, case_id, _outputs_of(summary), output_dir=run_output_dir_or_none(get_job(store, run_id)))
            if not index.confirmed:
                raise HTTPException(status_code=409, detail=OUTPUTS_CHANGED)
            resolved = [resolve_run_locator_targets(sources, index.resolve) for sources in located]
        rows = RunRows(store, run_id, run_output_dir_or_none(get_job(store, run_id)))
        for draft, targets in zip(checked, resolved, strict=True):
            draft.sources = memory_sources(rows, targets)
        with database.write_transaction() as connection:
            written = write_entries(connection, case_id, checked, author=author, session_ref=session_ref)
    except CaseMemoryError as exc:
        raise memory_http_error(exc) from exc
    except CaseDatabaseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"command": "memory.write", "run_id": run_id, "case_id": case_id, "count": len(written), "entries": written}


def workspace_case_memory(
    store: RunJobStore, workspace: CaseWorkspace, case_id: str, *, state: str, kind: str | None
) -> dict[str, object]:
    """The memory entries of every run linked to the workspace case, newest first."""
    kinds, states = _kind_filter(kind), _state_filter(state)
    try:
        snapshots = workspace.intake.list_snapshots(case_id)
    except CaseDatabaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    runs: list[dict[str, object]] = []
    entries: list[dict[str, object]] = []
    for snapshot in snapshots:
        run_id = str(snapshot["run_id"])
        run: dict[str, object] = {"run_id": run_id, "evidence_citation_id": snapshot.get("evidence_citation_id", "")}
        runs.append(run)
        try:
            job = store.get_for_outputs(run_id)
        except RunControlConflict as exc:
            run["error"] = str(exc)
            continue
        except KeyError:
            job = None
        if job is None or job.summary is None:
            run["error"] = "처리 작업을 찾을 수 없거나 아직 끝나지 않았습니다"
            continue
        if is_unconfined_import(job):
            # WHY: a legacy import's summary output_dir is unproven, so its SQLite case DB is never read as this case's evidence notes.
            run["error"] = UNCONFINED_IMPORT_MESSAGE
            continue
        database_path, run_case = canonical_run_case(job.summary, run_id)
        run["run_case_id"] = run_case
        try:
            with _read_only(database_path) as connection:
                found = (
                    list_entries(connection, run_case, kinds=kinds, states=states)
                    if connection is not None
                    else []
                )
        except HTTPException as exc:
            # WHY: one run's unreadable SQLite case DB is reported on that run, like a run that cannot be found; the other runs' notes still show.
            run["error"] = str(exc.detail)
            continue
        run["entry_count"] = len(found)
        entries.extend({**entry, "run_id": run_id, "run_case_id": run_case} for entry in found)
    entries.sort(key=lambda entry: (str(entry["created_at"]), str(entry["citation_id"])), reverse=True)
    return {"command": "case.memory", "case_id": case_id, "read_only": True, "runs": runs, "count": len(entries), "entries": entries}


def build_memory_router(store: RunJobStore, case_db_router: APIRouter, workspace: CaseWorkspace) -> APIRouter:
    router = APIRouter()
    ensure_case_db = _endpoint(case_db_router, "ensure_run_case_db")

    @router.get("/api/runs/{run_id}/memory/brief")
    def memory_brief(
        run_id: str,
        budget_tokens: int = Query(BRIEF_DEFAULT_TOKENS, ge=BRIEF_MIN_TOKENS, le=BRIEF_MAX_TOKENS),
        since: str | None = Query(None, max_length=120),
    ) -> dict[str, object]:
        summary = get_finished_job(store, run_id).summary
        database_path, case_id = canonical_run_case(summary, run_id)
        with _read_only(database_path) as connection:
            try:
                # WHY: no case DB yet: the brief of an empty case (same schema shape, nothing written).
                with closing(sqlite3.connect(":memory:")) if connection is None else nullcontext(connection) as source:
                    brief = build_brief(source, case_id, budget=budget_tokens, since=since or "")
            except CaseMemoryError as exc:
                raise memory_http_error(exc) from exc
        return {"command": "memory.brief", "run_id": run_id, "case_id": case_id, **brief}

    @router.get("/api/runs/{run_id}/memory")
    def memory_search(
        run_id: str,
        q: str = Query("", max_length=200),
        kind: str | None = Query(None, max_length=80),
        state: str = Query("active", max_length=80),
        limit: int = Query(20, ge=1, le=SEARCH_LIMIT_MAX),
    ) -> dict[str, object]:
        summary = get_finished_job(store, run_id).summary
        database_path, case_id = canonical_run_case(summary, run_id)
        kinds, states = _kind_filter(kind), _state_filter(state)
        entries: list[dict[str, object]] = []
        mode = "list"
        with _read_only(database_path) as connection:
            if connection is not None:
                try:
                    entries, mode = search_entries(connection, case_id, query=q, kinds=kinds, states=states, limit=limit)
                except CaseMemoryError as exc:
                    raise memory_http_error(exc) from exc
        return {
            "command": "memory.search",
            "run_id": run_id,
            "case_id": case_id,
            "query": q,
            "search_mode": mode,
            "count": len(entries),
            "entries": entries,
        }

    @router.get("/api/runs/{run_id}/memory/{citation_id}")
    def memory_get(run_id: str, citation_id: str, verify: bool = True) -> dict[str, object]:
        return read_memory_entry(store, run_id, citation_id, verify=verify)

    @router.post("/api/runs/{run_id}/memory")
    def memory_write(run_id: str, request: MemoryWriteRequest) -> dict[str, object]:
        return write_memory(store, ensure_case_db, run_id, request)

    @router.post("/api/runs/{run_id}/memory/{citation_id}/withdraw")
    def memory_withdraw(run_id: str, citation_id: str, request: MemoryCloseRequest) -> dict[str, object]:
        return close_memory_entry(store, run_id, citation_id, request, "withdraw")

    @router.post("/api/runs/{run_id}/memory/{citation_id}/done")
    def memory_done(run_id: str, citation_id: str, request: MemoryCloseRequest) -> dict[str, object]:
        return close_memory_entry(store, run_id, citation_id, request, "done")

    @router.post("/api/runs/{run_id}/memory/{citation_id}/reopen")
    def memory_reopen(run_id: str, citation_id: str, request: MemoryCloseRequest) -> dict[str, object]:
        return close_memory_entry(store, run_id, citation_id, request, "reopen")

    @router.get("/api/cases/{case_id}/memory")
    def case_memory(
        case_id: str,
        state: str = Query("active", max_length=80),
        kind: str | None = Query(None, max_length=80),
    ) -> dict[str, object]:
        """The notes of every run linked to the workspace case, each with the run it came from (read-only)."""
        return workspace_case_memory(store, workspace, case_id, state=state, kind=kind)

    return router
