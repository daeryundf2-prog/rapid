"""Action API v1 routes (docs/ai-action-api.md): one contract for the console and an agent.

* ``GET /api/actions`` -- the machine-readable catalog (version, actions, selection forms).
* ``POST /api/runs/{run_id}/actions/select`` -- analyse a selection; read-only.
* ``POST /api/runs/{run_id}/actions/mark`` -- check/tag every row of a selection. ``dry_run``
  defaults to true (preview only); applying goes through ``POST /api/case-db/review-batch`` of
  the run's canonical case DB (created on first use like the console's first mark), so marks,
  tags, history and their Korean errors are the review-batch ones; a preview refuses what an
  apply would refuse and writes nothing. ``actor.kind = "agent"`` records the reviewer as
  ``agent:<name>``, which keeps AI marks apart from people's in the history; a person without
  a name is ``RAPIDTRIAGE_REVIEWER`` or ``local-user``. With per-user tokens
  (``RAPIDTRIAGE_TOKENS_FILE``) the token decides: an ``agent:`` token is always that agent,
  a person's token records the person, or ``agent:<name>@<person>`` for an agent they run.
  An optional ``memory`` writes a case-memory ``decision`` citing the marked rows in the
  batch's own transaction (``routes_memory`` holds the other case-memory routes).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Sequence
from contextlib import nullcontext
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from fastapi.routing import APIRoute
from pydantic import Field, StrictBool

from ...core.case_db.case_memory import (
    SOURCES_MAX,
    CaseMemoryError,
    MarkMemory,
    clean_session_ref,
    mark_memory_scope,
    validate_draft,
)
from ...core.case_db.review import normalize_tags
from ...core.case_db.review_schema import ReviewToolError, normalize_tag_name
from ...core.case_db.run_locator import (
    RunLocatorIndex,
    RunOutputRows,
    canonical_run_case,
)
from ...core.jobs import RunJobStore
from ...core.user_tokens import ACTOR_NAME_MAX, AGENT_PREFIX
from .actions import (
    API_VERSION,
    MAX_TARGETS,
    ActionBody,
    ActionSelection,
    profile,
    resolve_selection,
)
from .case_workspace import refuse_unwritable_run_output
from .finished_runs import get_finished_job
from .helpers import (
    decided_author,
    get_job,
    get_named_output,
    get_output_path,
    resolve_request_reviewer,
    run_output_dir_or_none,
    token_actor,
)
from .json_rows import LazyRows, large_output_index
from .memory_sources import RunRows, memory_sources
from .models import CaseDbReviewBatchRequest, RunCaseDbEnsureRequest
from .present_outputs import refuse_other_outputs, run_outputs_id
from .routes_case_db import resolve_run_locator_targets
from .routes_review_tools import check_tag_batch_fields


class ActionActor(ActionBody):
    kind: Literal["human", "agent"] = "human"
    name: str | None = Field(default=None, max_length=ACTOR_NAME_MAX)


# The author every other review-tool write records when nobody is named (routes_review_tools).
UNNAMED_HUMAN = "local-user"


def actor_reviewer(actor: ActionActor) -> str:
    """The history author of a mark: ``agent:<name>``, else the person's name, never empty.

    An unnamed person is ``RAPIDTRIAGE_REVIEWER`` or ``local-user`` (as the tag-id path
    records), never the row's previous reviewer. A ``human`` cannot use an ``agent:`` name:
    that would pass a person's mark off as an AI's. A per-user token outranks the body: an
    ``agent:`` token is that agent whatever ``actor`` says, a person's token names the person
    (``agent:<name>@<person>`` when ``actor.kind`` says an agent of theirs acts).
    """
    name = (actor.name or "").strip()
    identity = token_actor()
    if identity and identity.casefold().startswith(AGENT_PREFIX):
        return identity
    if actor.kind == "agent":
        if "@" in name:
            # agent:<name>@<person> must name one person: "x@lee" sent by kim would read as lee's agent.
            raise HTTPException(status_code=422, detail="에이전트 이름(actor.name)에는 '@'를 쓸 수 없습니다.")
        agent = f"{AGENT_PREFIX}{name or 'unnamed'}"
        return f"{agent}@{identity}" if identity else agent
    if name.casefold().startswith(AGENT_PREFIX):
        raise HTTPException(
            status_code=422,
            detail="사람(actor.kind=human)의 이름은 'agent:'로 시작할 수 없습니다. 에이전트는 actor.kind를 'agent'로 보내세요.",
        )
    return resolve_request_reviewer(name) or UNNAMED_HUMAN


# The console's review statuses (frontend reviewActions); "excluded" also leaves the report.
ReviewStatus = Literal["relevant", "needs-review", "excluded", "unreviewed"]


class ActionMark(ActionBody):
    status: ReviewStatus | None = None
    tag_ids: list[int] | None = None
    add_tags: list[str] | None = None
    include_in_report: bool | None = None
    note: str | None = None


class SelectRequest(ActionBody):
    selection: ActionSelection
    sample: int = Field(5, ge=0, le=50)


class MarkMemoryNote(ActionBody):
    """The ``decision`` note an applied mark writes with its marks (case memory)."""

    text: str
    claim_level: str | None = None
    session_ref: str | None = None


class MarkRequest(ActionBody):
    selection: ActionSelection
    mark: ActionMark
    # Only a JSON boolean: "false", "0", "no" or 0 must not apply by lax coercion (422 instead).
    dry_run: StrictBool = True
    actor: ActionActor = Field(default_factory=ActionActor)
    memory: MarkMemoryNote | None = None
    # WHY: provenance: a locator is a place in an output file; ``outputs_id`` of the preview says which files it was read from.
    outputs_id: str | None = None


ACTION_CATALOG: dict[str, object] = {
    "version": API_VERSION,
    "doc": "docs/ai-action-api.md",
    "limit": MAX_TARGETS,
    "selection_forms": {
        "rows": "[{collection, kind?, locator}] -- 화면의 행 로케이터를 그대로",
        "timeline": "{from?, to?, contains?, event_types?} -- 타임라인 시간 범위·문구·이벤트 유형",
        "related": "{relation: time_window|same_path|same_name, anchor?: {collection:'timeline', locator:'/events/N'}, at?, path?, window_s?}",
    },
    "actions": [
        {
            "id": "select",
            "method": "POST",
            "path": "/api/runs/{run_id}/actions/select",
            "body": "{selection, sample?}",
            "summary": "선택한 행을 분석한다: 건수, 시간 범위, 출처·이벤트 유형별 건수, 상위 경로, 예시 행. 아무것도 바꾸지 않는다.",
        },
        {
            "id": "mark",
            "method": "POST",
            "path": "/api/runs/{run_id}/actions/mark",
            "body": "{selection, mark: {status? | tag_ids? | add_tags? | include_in_report? | note?}, dry_run=true, actor: {kind: human|agent, name?}, memory?: {text, claim_level?, session_ref?}}",
            "summary": "선택한 행 전부를 체크·태그한다. dry_run=true(기본)는 미리보기만, false(JSON 불리언)일 때 적용한다. 미리보기도 적용과 같은 검사로 거절한다. tag_ids는 다른 표시와 함께 보낼 수 없다. memory를 보내면 적용할 때 선택 행을 근거로 하는 결정(decision) 메모를 같은 트랜잭션에 남긴다.",
        },
        {"id": "tags", "method": "GET", "path": "/api/cases/{case_id}/tags?run_id={run_id}", "summary": "태그 id 목록(mark.tag_ids에 쓴다)."},
        {"id": "history", "method": "GET", "path": "/api/runs/{run_id}/review-history", "summary": "행별 표시 이력(작성자 agent:<이름> 포함). 항목마다 그 판정을 근거로 쓴 메모(memory_refs)."},
        {
            "id": "memory-brief",
            "method": "GET",
            "path": "/api/runs/{run_id}/memory/brief",
            "query": "budget_tokens=2000(500-4000), since?=<brief_id>",
            "summary": "세션 시작에 읽는 케이스 메모 요약. 남은 일 → 결정 → 사실 → 가설 순, 예산을 넘으면 한 줄로 줄이고 그래도 넘으면 개수만. 같은 brief_id면 같은 텍스트. since를 주면 그 뒤 바뀐 것만.",
        },
        {
            "id": "memory-search",
            "method": "GET",
            "path": "/api/runs/{run_id}/memory",
            "query": "q?, kind?, state=active|superseded|withdrawn|done|all, limit=20(≤100)",
            "summary": "케이스 메모 검색(3자 이상 trigram FTS, 1-2자는 부분 문자열).",
        },
        {
            "id": "memory-get",
            "method": "GET",
            "path": "/api/runs/{run_id}/memory/{citation_id}",
            "query": "verify=true",
            "summary": "메모 한 건의 본문·근거·이력. verify=true(기본)면 서버가 근거 행을 다시 읽어 행 요약·해시 일치·현재 판정을 준다. 보고서용 재확인은 이것으로 한다.",
        },
        {
            "id": "memory-write",
            "method": "POST",
            "path": "/api/runs/{run_id}/memory",
            "body": "{entries: [{kind: fact|decision|open_item|hypothesis, text, claim_level?, sources?: [{collection, kind?, locator}], valid_from?, valid_to?, supersedes?}], actor, session_ref?}",
            "summary": "메모를 쓴다(한 번에 50건, 항목당 근거 200행, 본문 1,000자). 판정을 바꾸지 않고 철회할 수 있어 dry_run 없이 바로 적용한다. 사실에는 근거 행이 필요하다. supersedes는 이전 항목을 대체한다.",
        },
        {
            "id": "memory-withdraw",
            "method": "POST",
            "path": "/api/runs/{run_id}/memory/{citation_id}/withdraw",
            "body": "{reason, actor}",
            "summary": "메모를 철회한다(사유 필수, 삭제 아님).",
        },
        {
            "id": "memory-done",
            "method": "POST",
            "path": "/api/runs/{run_id}/memory/{citation_id}/done",
            "body": "{note?, actor}",
            "summary": "남은 일(open_item)을 완료로 닫는다.",
        },
        {
            "id": "memory-reopen",
            "method": "POST",
            "path": "/api/runs/{run_id}/memory/{citation_id}/reopen",
            "body": "{note?, actor}",
            "summary": "완료한 남은 일을 다시 연다.",
        },
        {
            "id": "memory-case",
            "method": "GET",
            "path": "/api/cases/{case_id}/memory",
            "query": "state=active, kind?",
            "summary": "워크스페이스 케이스에 연결된 처리 작업들의 메모를 처리 작업별 출처와 함께 합쳐 보여 준다(읽기 전용).",
        },
    ],
}


def _endpoint(router: APIRouter, name: str) -> Callable[..., Any]:
    for route in router.routes:
        if isinstance(route, APIRoute) and route.name == name:
            return route.endpoint
    raise RuntimeError(f"case-db router has no {name} route")


def check_run_targets(store: RunJobStore, run_id: str, targets: list[dict[str, str]], tag_ids: Sequence[int] = ()) -> None:
    """Refuse what writing to ``targets`` of the run would refuse, read-only.

    Runs for a preview and before an apply (marks and memory sources), so both accept and
    reject alike, and nothing (not even the case DB: ``ensure`` imports the whole run) is created
    before the checks pass. With the run's case already imported the locators and ``tag_ids``
    resolve exactly as the review batch resolves them; before that, locators are checked against
    the run output rows the import would keep, and no tag exists yet.
    """
    job = get_finished_job(store, run_id)
    raw_outputs = job.summary.get("outputs")
    outputs: dict[str, object] = raw_outputs if isinstance(raw_outputs, dict) else {}
    output_dir = run_output_dir_or_none(job)
    database_path, case_id = canonical_run_case(job.summary, run_id)
    imported = False
    live_tags: set[int] = set()
    if database_path.is_file():
        try:
            connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)
            try:
                index = RunLocatorIndex(connection, case_id, outputs, output_dir=output_dir)
                imported = index.confirmed
                if imported:
                    resolve_run_locator_targets(targets, index.resolve)
                if tag_ids:
                    live_tags = {
                        int(row[0])
                        for row in connection.execute(
                            "SELECT id FROM case_tag WHERE case_id = ? AND COALESCE(deleted_at, '') = ''", (case_id,)
                        )
                    }
            finally:
                connection.close()
        except sqlite3.Error as exc:
            raise HTTPException(status_code=400, detail=f"케이스 DB를 읽을 수 없습니다: {exc}") from exc
    if not imported:
        rows = RunOutputRows(outputs, output_dir=output_dir)
        resolve_run_locator_targets(
            targets,
            lambda collection, locator, kind: (collection, locator) if rows.exists(collection, locator, kind) else None,
        )
    missing = [tag_id for tag_id in tag_ids if tag_id not in live_tags]
    if missing:
        raise HTTPException(status_code=404, detail=f"태그를 찾을 수 없습니다: {missing[0]}")


def memory_http_error(exc: CaseMemoryError) -> HTTPException:
    return HTTPException(status_code=exc.status, detail=str(exc))


def _timeline_events(store: RunJobStore, run_id: str) -> Callable[[], Sequence[object]]:
    def load() -> Sequence[object]:
        index = large_output_index(get_output_path(store, run_id, "timeline"))
        if index is not None and index.count("events") is not None:
            return LazyRows(index, "events")
        events = get_named_output(store, run_id, "timeline").get("events")
        return events if isinstance(events, list) else []

    return load


def _mark_memory(
    store: RunJobStore,
    run_id: str, request: MarkRequest, reviewer: str, targets: list[dict[str, str]], mark: dict[str, object]
) -> MarkMemory:
    """The decision note of an applied mark: its first ``SOURCES_MAX`` rows read and hashed now."""
    note = request.memory
    assert note is not None
    try:
        _, text, claim_level, _, _ = validate_draft(
            kind="decision", text=note.text, claim_level=note.claim_level, source_count=min(len(targets), SOURCES_MAX)
        )
        session_ref = clean_session_ref(note.session_ref)
    except CaseMemoryError as exc:
        raise memory_http_error(exc) from exc
    job = get_job(store, run_id)
    output_dir = run_output_dir_or_none(job)
    sources = memory_sources(
        RunRows(store, run_id, output_dir),
        [{**target, "target_type": "", "target_id": ""} for target in targets[:SOURCES_MAX]],
    )
    return MarkMemory(
        text=text,
        claim_level=claim_level,
        author=reviewer,
        session_ref=session_ref,
        sources={(source.collection, source.kind, source.locator): source for source in sources},
        payload={
            "origin": "actions.mark",
            "mark": mark,
            # WHY: above SOURCES_MAX rows only the first ones are cited; the selection and its size are the provenance of what was marked.
            "selection": request.selection.model_dump(by_alias=True, exclude_none=True),
            "selected_count": len(targets),
            "sources_truncated": len(targets) > SOURCES_MAX,
        },
    )


def mark_selected_rows(
    store: RunJobStore,
    ensure_case_db: Callable[[str, RunCaseDbEnsureRequest], dict[str, object]],
    review_batch: Callable[[CaseDbReviewBatchRequest], dict[str, object]],
    run_id: str,
    request: MarkRequest,
) -> dict[str, object]:
    """Preview (``dry_run``) or apply one mark to the selected rows."""
    # An empty tag list marks nothing (it used to write a no-op mark on every row).
    mark = {key: value for key, value in request.mark.model_dump(exclude_none=True).items() if value != []}
    if mark.get("status") == "excluded":
        mark.setdefault("include_in_report", False)
    if not mark:
        raise HTTPException(status_code=422, detail="mark에 적용할 표시(status, tag_ids, add_tags, include_in_report, note)가 없습니다.")
    if "tag_ids" in mark:
        check_tag_batch_fields(mark.get)
    reviewer = actor_reviewer(request.actor)
    job = get_finished_job(store, run_id)
    refuse_other_outputs(job, request.outputs_id)
    seen = run_outputs_id(job)
    resolved = resolve_selection(request.selection, _timeline_events(store, run_id))
    summary = profile(resolved, sample=0)
    payload: dict[str, object] = {
        "command": "actions.mark",
        "version": API_VERSION,
        "run_id": run_id,
        "dry_run": request.dry_run,
        "outputs_id": seen,
        "mark": mark,
        "actor": {"kind": "agent" if reviewer.casefold().startswith(AGENT_PREFIX) else "human", "reviewer": reviewer},
        **summary,
    }
    if not resolved.targets:
        raise HTTPException(status_code=422, detail="선택한 행이 없습니다. 선택 조건을 확인하세요.")
    if summary["over_limit"]:
        raise HTTPException(
            status_code=422,
            detail=f"선택한 행이 {len(resolved.targets):,}건으로 한 번에 표시할 수 있는 {MAX_TARGETS:,}건을 넘습니다. 범위를 좁히세요.",
        )
    if request.memory is not None:
        # WHY: a preview refuses a note an apply would refuse (same verdict); it never writes one.
        try:
            validate_draft(kind="decision", text=request.memory.text, claim_level=request.memory.claim_level)
            clean_session_ref(request.memory.session_ref)
        except CaseMemoryError as exc:
            raise memory_http_error(exc) from exc
    check_run_targets(store, run_id, resolved.targets, request.mark.tag_ids or [])
    # WHY: a preview refuses a tag name the apply's review batch refuses (same verdict and status, review_schema).
    try:
        for name in normalize_tags(request.mark.add_tags or []):
            normalize_tag_name(name)
    except ReviewToolError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    if request.dry_run:
        if request.memory is not None:
            payload["memory"] = {"would_write": "decision", "source_count": min(len(resolved.targets), SOURCES_MAX)}
        return payload
    refuse_unwritable_run_output(store, run_id)
    memory = _mark_memory(store, run_id, request, reviewer, resolved.targets, mark) if request.memory is not None else None
    handle = ensure_case_db(run_id, RunCaseDbEnsureRequest())
    batch = CaseDbReviewBatchRequest(
        database=str(handle["database"]),
        case_id=str(handle["case_id"]),
        run_id=run_id,
        outputs_id=seen,
        targets=resolved.targets,
        reviewer=reviewer,
        **mark,
    )
    # The author is decided above (agent:<name>[@<person>]); the batch must not resolve it again.
    # WHY: the decision note (if any) is written inside the batch's SQLite transaction (case_memory).
    with decided_author(reviewer), (mark_memory_scope(memory) if memory is not None else nullcontext()):
        result = review_batch(batch)
    payload["case_id"] = handle["case_id"]
    payload["updated_count"] = result.get("updated_count", 0)
    if memory is not None:
        payload["memory"] = memory.written
    return payload


def build_actions_router(store: RunJobStore, case_db_router: APIRouter) -> APIRouter:
    router = APIRouter()
    ensure_case_db = _endpoint(case_db_router, "ensure_run_case_db")
    review_batch = _endpoint(case_db_router, "mark_case_db_reviews_batch")

    @router.get("/api/actions")
    def action_catalog() -> dict[str, object]:
        return ACTION_CATALOG

    @router.post("/api/runs/{run_id}/actions/select")
    def select_rows(run_id: str, request: SelectRequest) -> dict[str, object]:
        seen = run_outputs_id(get_finished_job(store, run_id))
        resolved = resolve_selection(request.selection, _timeline_events(store, run_id))
        return {"command": "actions.select", "version": API_VERSION, "run_id": run_id, "outputs_id": seen, **profile(resolved, sample=request.sample)}

    @router.post("/api/runs/{run_id}/actions/mark")
    def mark_rows(run_id: str, request: MarkRequest) -> dict[str, object]:
        return mark_selected_rows(store, ensure_case_db, review_batch, run_id, request)

    return router
