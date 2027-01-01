"""Run-level services of the search index API (plan search-2026-10-13 §3.2–3.3).

* index status (``none|building|ready|stale|corrupt|build-failed-swap``) for
  ``/search/index``, ``/runs``, ``/tree``;
* auto builds: full on run completion (``RunJobStore`` completion hook) and
  incremental after another analysis saves its terminal checkpoint;
* history: ``<run>/search/history.sqlite`` table ``search_history`` (last
  ``HISTORY_KEEP`` searches, each with the server's actor), written off the event loop
  by one writer thread;
* review marks of the run (``review_map_entries``) for ``review:``/``tag:``
  filters and the rows' ``review`` overlay (``truncated`` past ``REVIEW_MARK_LIMIT``);
* the per-run concurrency limit (429); a slot is held until the worker
  thread really ends and is released in a ``finally``.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ...core.case_db.base import now_iso
from ...core.evidence_text import EvidenceConnection, json_text
from ...core.jobs import RunJob, RunJobStore
from ...core.search_index.build import (
    SEARCH_INDEX_KIND,
    SWAP_FAILED_STATUS,
    read_index_meta,
    stale_reasons,
)
from ...core.search_index.query import QueryError
from ...core.search_index.schema import INDEX_FILE_NAME
from .analyses import (
    ACTIVE_STATUSES,
    ANALYSIS_RUNNER,
    AnalysisContext,
    AnalysisOwner,
    public_state,
    run_scope,
)
from .helpers import (
    get_job,
    resolve_request_reviewer,
    run_output_dir_or_none,
    served_run_output_dir,
)

LOGGER = logging.getLogger(__name__)

AUTO_INDEX_ENV = "RAPIDTRIAGE_SEARCH_AUTO_INDEX"
MAX_CONCURRENT_QUERIES = 4
#: Actor recorded when the server names nobody (single token, no ``RAPIDTRIAGE_REVIEWER``).
UNNAMED_ACTOR = "local-user"
REVIEW_MARK_LIMIT = 50_000
HISTORY_KEEP = 500
HISTORY_DIR = "search"
HISTORY_FILE = "history.sqlite"
CORRUPT_INDEX = "검색 색인을 읽을 수 없습니다({reason}). 처리 단계에서 색인을 다시 만드세요"
NOT_COMPLETED = "완료된 처리 작업이 아닙니다"
NO_INDEX = "검색 색인이 없습니다. 처리 단계에서 색인을 만드세요"
INDEX_BUSY = "이미 색인을 만드는 중입니다"
TOO_MANY = "검색이 너무 많이 실행 중입니다"


def auto_index_enabled() -> bool:
    return os.environ.get(AUTO_INDEX_ENV, "1").strip().lower() not in {"0", "false", "no", "off"}


# ---------------------------------------------------------------------------
# run scope / status
# ---------------------------------------------------------------------------


def completed_run(store: RunJobStore, run_id: str) -> tuple[RunJob, Path]:
    job = get_job(store, run_id)
    if job.summary is None or job.status not in {"completed", "failed"}:
        raise HTTPException(status_code=409, detail=NOT_COMPLETED)
    try:
        return job, served_run_output_dir(job)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=NOT_COMPLETED) from exc


def index_path_of(job: RunJob) -> Path | None:
    output_dir = run_output_dir_or_none(job)
    return output_dir / INDEX_FILE_NAME if output_dir is not None else None


def search_index_available(job: RunJob) -> bool:
    """One ``stat`` (``GET /api/runs`` rows)."""
    path = index_path_of(job)
    return bool(path is not None and path.is_file())


def latest_build(output_dir: Path) -> dict[str, object] | None:
    return ANALYSIS_RUNNER.latest(output_dir, [SEARCH_INDEX_KIND])


def index_status(job: RunJob, *, include_reasons: bool = True) -> dict[str, Any]:
    """``GET …/search/index`` payload (also the tree's ``index_status``)."""
    payload: dict[str, Any] = {
        "status": "none",
        "build_id": None,
        "built_at": None,
        "index_version": None,
        "doc_count": 0,
        "by_domain": {},
        "db_bytes": 0,
        "analyses_indexed": [],
        "tokenizer": None,
        "index_tokenizer": None,
        "tz": None,
        "building": None,
    }
    output_dir = run_output_dir_or_none(job)
    if output_dir is None:
        return payload
    path = output_dir / INDEX_FILE_NAME
    # WHY: evidence: a build that ends between the two reads must be seen as running. Read the other way round, its new index
    # is judged by the entries of the old one and called outdated.
    latest = latest_build(output_dir)
    meta, unreadable = read_index_meta(path)
    if latest is not None:
        payload["last_build"] = public_state(latest)
        if latest.get("status") in ACTIVE_STATUSES:
            payload["building"] = public_state(latest)
    if meta is not None:
        summary = meta.get("summary") if isinstance(meta.get("summary"), Mapping) else {}
        payload.update(
            {
                "status": "ready",
                "build_id": meta.get("build_id"),
                "built_at": meta.get("built_at"),
                "updated_at": meta.get("updated_at"),
                "index_version": meta.get("index_version"),
                "doc_count": int(summary.get("doc_count") or 0),
                "row_count": int(summary.get("row_count") or 0),
                "by_domain": summary.get("by_domain") or {},
                "skipped": summary.get("skipped") or {},
                "db_bytes": path.stat().st_size if path.is_file() else 0,
                "analyses_indexed": meta.get("analyses_indexed") or [],
                "tokenizer": meta.get("tokenizer"),
                "index_tokenizer": meta.get("tokenizer"),
                "tz": meta.get("tz") or None,
            }
        )
        if include_reasons:
            reasons = stale_reasons(meta, job.summary, output_dir, ANALYSIS_RUNNER.load_state)
            if reasons:
                payload["status"] = "stale"
                payload["stale_reason"] = reasons[0]
                payload["stale_reasons"] = reasons
    swap = _failed_swap(latest, meta)
    if swap is not None:
        # The old index (if any) still answers queries; the newest build could not replace it.
        payload["status"] = SWAP_FAILED_STATUS
        payload["swap_error"] = swap
    if meta is None and unreadable is not None:
        payload["status"] = "corrupt"
        payload["corrupt_reason"] = unreadable
    if payload["building"] is not None:
        payload["status"] = "building"
    return payload


def _failed_swap(latest: Mapping[str, object] | None, meta: Mapping[str, object] | None) -> str | None:
    if latest is None or latest.get("status") != "failed":
        return None
    summary = latest.get("summary") if isinstance(latest.get("summary"), Mapping) else {}
    if summary.get("status") != SWAP_FAILED_STATUS:
        return None
    if meta is not None and str(meta.get("updated_at") or meta.get("built_at") or "") > str(latest.get("finished_at") or ""):
        return None  # a later build or update replaced it
    return str(summary.get("swap_error") or latest.get("error") or "")


# ---------------------------------------------------------------------------
# builds
# ---------------------------------------------------------------------------


def submit_build(
    store: RunJobStore, run_id: str, options: Mapping[str, object], *, owner: object | None, requested_by: str | None = None
) -> dict[str, object]:
    scope = run_scope(store, run_id)  # 409 unless completed/failed
    latest = latest_build(scope.output_dir)
    if latest is not None and latest.get("status") in ACTIVE_STATUSES:
        raise HTTPException(status_code=409, detail=INDEX_BUSY)
    try:
        return ANALYSIS_RUNNER.submit(scope, SEARCH_INDEX_KIND, options, owner=owner, requested_by=requested_by)
    except HTTPException as exc:
        if exc.status_code == 409:
            raise HTTPException(status_code=409, detail=INDEX_BUSY) from exc
        raise


def auto_build_on_completion(store: RunJobStore, job: RunJob, *, owner: object | None) -> None:
    """RunJobStore completion hook: a full index build for every completed run (best effort)."""
    if not auto_index_enabled() or job.summary is None:
        return
    try:
        submit_build(store, job.run_id, {"mode": "full"}, owner=owner)
    except HTTPException as exc:
        LOGGER.info("search index auto build skipped for %s: %s", job.run_id, exc.detail)
    except Exception:  # never fail the run because of the index
        LOGGER.exception("search index auto build failed to start for %s", job.run_id)


def auto_incremental_after_analysis(context: AnalysisContext) -> None:
    """Index confirmed rows, including partial results, when the run has an idle index."""
    owner = context.owner
    if not isinstance(owner, AnalysisOwner) or not owner.auto_search_index:
        return
    if not auto_index_enabled() or context.spec.kind == SEARCH_INDEX_KIND:
        return
    if context.state.get("status") != "completed" and not context.state.get("row_count"):
        return
    scope = context.scope
    if not (scope.output_dir / INDEX_FILE_NAME).is_file():
        return
    latest = latest_build(scope.output_dir)
    if latest is not None and latest.get("status") in ACTIVE_STATUSES:
        return  # the running build reads finished analyses itself; stale detection covers the rest
    analysis_id = str(context.state.get("analysis_id") or "")
    try:
        ANALYSIS_RUNNER.submit(scope, SEARCH_INDEX_KIND, {"mode": "incremental", "analysis_ids": [analysis_id]}, origin=context)
    except HTTPException as exc:
        LOGGER.info("search index incremental update skipped for %s: %s", analysis_id, exc.detail)
    except Exception:
        LOGGER.exception("search index incremental update failed to start for %s", analysis_id)


# ---------------------------------------------------------------------------
# concurrency
# ---------------------------------------------------------------------------


class QuerySlot:
    """One of a run's query slots. ``release`` is idempotent; ``claim`` marks the worker as started."""

    def __init__(self, limiter: QueryLimiter, run_id: str) -> None:
        self.limiter = limiter
        self.run_id = run_id
        self._lock = threading.Lock()
        self.started = False
        self.released = False

    def claim(self) -> bool:
        """The worker thread starts (``False``: the slot was already given back, do not run)."""
        with self._lock:
            if self.released:
                return False
            self.started = True
            return True

    def release(self) -> None:
        with self._lock:
            if self.released:
                return
            self.released = True
        self.limiter._release(self.run_id)

    def release_unstarted(self) -> bool:
        """Give the slot back unless a worker has it (``True``: no worker has started or will)."""
        with self._lock:
            if self.started:
                return False
            first = not self.released
            self.released = True
        if first:
            self.limiter._release(self.run_id)
        return True


class QueryLimiter:
    def __init__(self, limit: int = MAX_CONCURRENT_QUERIES) -> None:
        self.limit = limit
        self._lock = threading.Lock()
        self._active: dict[str, int] = {}

    def acquire(self, run_id: str) -> QuerySlot:
        """A slot or 429; the caller must ``release`` it in a ``finally``."""
        with self._lock:
            if self._active.get(run_id, 0) >= self.limit:
                raise HTTPException(status_code=429, detail=TOO_MANY)
            self._active[run_id] = self._active.get(run_id, 0) + 1
        return QuerySlot(self, run_id)

    def _release(self, run_id: str) -> None:
        with self._lock:
            remaining = self._active.get(run_id, 1) - 1
            if remaining <= 0:
                self._active.pop(run_id, None)
            else:
                self._active[run_id] = remaining

    def active(self, run_id: str) -> int:
        with self._lock:
            return self._active.get(run_id, 0)

    @contextmanager
    def slot(self, run_id: str) -> Iterator[QuerySlot]:
        held = self.acquire(run_id)
        try:
            yield held
        finally:
            held.release()


QUERY_LIMITER = QueryLimiter()


def run_case(job: RunJob, run_id: str) -> tuple[Path, str]:
    from ...core.case_db.run_locator import canonical_run_case

    assert job.summary is not None
    return canonical_run_case(job.summary, run_id)


def run_case_exists(database: Path, case_id: str) -> bool:
    if not database.is_file():
        return False
    try:
        connection = sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        return False
    try:
        return connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (case_id,)).fetchone() is not None
    except sqlite3.Error:
        return False
    finally:
        connection.close()


class ReviewMarks:
    """Review marks of the run's case DB, loaded at most once per request (``truncated`` past the limit)."""

    def __init__(self, job: RunJob, run_id: str) -> None:
        self.job = job
        self.run_id = run_id
        self._marks: list[dict[str, object]] | None = None
        self._loaded = False
        self.truncated = False
        self.error = ""

    def load(self) -> list[dict[str, object]] | None:
        if self._loaded:
            return self._marks
        self._loaded = True
        from .run_review import review_map_entries

        database, case_id = run_case(self.job, self.run_id)
        if not database.is_file() or self.job.summary is None:
            return None
        outputs = self.job.summary.get("outputs")
        try:
            connection = sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)
            connection.row_factory = sqlite3.Row
            try:
                entries, truncated = review_map_entries(
                    connection,
                    case_id,
                    outputs if isinstance(outputs, dict) else {},
                    limit=REVIEW_MARK_LIMIT,
                    output_dir=run_output_dir_or_none(self.job),
                )
            finally:
                connection.close()
        except sqlite3.Error as exc:
            LOGGER.warning("review marks unavailable for %s: %s", self.run_id, exc)
            self.error = str(exc)
            return None
        self._marks = entries
        self.truncated = bool(truncated)
        return entries

    def for_conditions(self) -> list[dict[str, object]] | None:
        """:meth:`load` for ``review:`` conditions: a case DB that cannot be read is an error, not a case without marks."""
        marks = self.load()
        if self.error:
            raise QueryError(f"케이스 DB를 읽지 못해 리뷰 조건으로 검색할 수 없습니다: {self.error}. 잠시 뒤 다시 검색하세요", status=503)
        return marks

    def apply_truncation(self, result: dict[str, object], *, uses_review: bool) -> None:
        """Never silently wrong: past ``REVIEW_MARK_LIMIT`` marks, or without a readable case DB, the response says so."""
        if self.error:
            message = f"케이스 DB를 읽지 못해 판정이 있는지 확인할 수 없습니다: {self.error}. 판정 조건의 결과와 행의 판정 표시가 빠졌을 수 있습니다"
        elif self.truncated:
            message = f"리뷰 표시가 {REVIEW_MARK_LIMIT:,}건을 넘어 최근 {REVIEW_MARK_LIMIT:,}건만 반영했습니다"
        else:
            return
        query = result.get("query") if isinstance(result.get("query"), dict) else {}
        parsed = query.get("parsed") if isinstance(query.get("parsed"), dict) else {}
        warnings = parsed.get("warnings")
        if isinstance(warnings, list) and message not in warnings:
            warnings.append(message)
        if uses_review:
            result["review_marks_truncated"] = True
            page = result.get("page")
            if isinstance(page, dict):
                page["total_exact"] = False
            result["truncated"] = True
            result["truncated_reason"] = result.get("truncated_reason") or message

    def overlay(self, rows: list[dict[str, object]]) -> None:
        marks = self.load() or []
        if not marks:
            return
        by_key = {(str(mark.get("collection") or ""), str(mark.get("kind") or ""), str(mark.get("locator") or "")): mark for mark in marks}
        for row in rows:
            mark = by_key.get((str(row.get("collection") or ""), str(row.get("kind") or ""), str(row.get("locator") or "")))
            if mark is not None:
                row["review"] = {
                    "status": mark.get("status"),
                    "tags": mark.get("tags") or [],
                    "include_in_report": bool(mark.get("include_in_report")),
                    "citation_id": mark.get("citation_id"),
                }


# ---------------------------------------------------------------------------
# history (<run>/search/history.sqlite, written by one background thread)
# ---------------------------------------------------------------------------


class SearchHistory:
    """Search history of each run, written off the event loop and capped at ``HISTORY_KEEP`` rows.

    ``record`` only queues the entry; one writer thread drains the queue, one
    transaction per run directory, so a burst of searches costs one write.
    """

    def __init__(self) -> None:
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="search-history")
        self._lock = threading.Lock()
        self._pending: dict[Path, list[tuple[str, str, str, str, str]]] = {}
        self._scheduled = False

    @staticmethod
    def path_for(output_dir: Path) -> Path:
        return Path(output_dir) / HISTORY_DIR / HISTORY_FILE

    def submit(self, task: Callable[[], None]) -> Future[None]:
        def guarded() -> None:
            try:
                task()
            except Exception:  # history is best effort: never fails a search
                LOGGER.exception("search history task failed")

        return self._executor.submit(guarded)

    def record(self, output_dir: Path, params: Mapping[str, object], *, truncated: bool) -> None:
        """Queue one search; the actor is the requesting server actor (read here, on the request's context)."""
        entry = (
            now_iso(),
            resolve_request_reviewer(None) or UNNAMED_ACTOR,
            str(params.get("q") or ""),
            json_text(dict(params), sort_keys=True, default=str),
            "truncated" if truncated else "ok",
        )
        with self._lock:
            self._pending.setdefault(Path(output_dir), []).append(entry)
            if self._scheduled:
                return
            self._scheduled = True
        self.submit(self._drain)

    def flush(self, timeout: float = 30.0) -> None:
        """Wait for the writes queued so far (read-your-writes for ``GET …/history``)."""
        try:
            self._executor.submit(lambda: None).result(timeout=timeout)
        except Exception:
            LOGGER.warning("search history flush timed out")

    def _drain(self) -> None:
        with self._lock:
            pending, self._pending = self._pending, {}
            self._scheduled = False
        for output_dir, entries in pending.items():
            self._write(output_dir, entries)

    def _write(self, output_dir: Path, entries: list[tuple[str, str, str, str, str]]) -> None:
        path = self.path_for(output_dir)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(str(path), timeout=10, factory=EvidenceConnection)
        except (OSError, sqlite3.Error) as exc:
            LOGGER.warning("search history not recorded in %s: %s", output_dir, exc)
            return
        try:
            with connection:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS search_history (id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, "
                    "q TEXT NOT NULL, params_json TEXT NOT NULL, result TEXT NOT NULL)"
                )
                connection.executemany(
                    "INSERT INTO search_history (at, actor, q, params_json, result) VALUES (?, ?, ?, ?, ?)", entries
                )
                connection.execute(
                    "DELETE FROM search_history WHERE id <= (SELECT id FROM search_history ORDER BY id DESC LIMIT 1 OFFSET ?)",
                    (HISTORY_KEEP,),
                )
        except sqlite3.Error as exc:
            LOGGER.warning("search history not recorded in %s: %s", output_dir, exc)
        finally:
            connection.close()

    def read(self, output_dir: Path, limit: int) -> list[dict[str, object]]:
        path = self.path_for(output_dir)
        if not path.is_file():
            return []
        try:
            connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
        except sqlite3.Error:
            return []
        try:
            rows = connection.execute(
                "SELECT id, at, actor, params_json, result FROM search_history ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        except sqlite3.Error:
            return []
        finally:
            connection.close()
        history: list[dict[str, object]] = []
        for row_id, timestamp, actor, params_json, result in rows:
            try:
                params = json.loads(params_json or "{}")
            except ValueError:
                params = {}
            params = params if isinstance(params, dict) else {}
            history.append(
                {
                    "id": int(row_id),
                    "at": timestamp,
                    "actor": actor,
                    "q": params.get("q"),
                    "options": params.get("options") or {},
                    "sort": params.get("sort"),
                    "view": params.get("view"),
                    "total": params.get("total"),
                    "total_exact": params.get("total_exact"),
                    "elapsed_ms": params.get("elapsed_ms"),
                    "build_id": params.get("build_id"),
                    "result": result,
                }
            )
        return history


SEARCH_HISTORY = SearchHistory()


def search_history(job: RunJob, limit: int) -> list[dict[str, object]]:
    output_dir = run_output_dir_or_none(job)
    if output_dir is None:
        return []
    SEARCH_HISTORY.flush()
    return SEARCH_HISTORY.read(output_dir, limit)


def tree_search_node(job: RunJob) -> dict[str, Any]:
    """``/tree`` "검색 결과" node: index status."""
    status = index_status(job)
    return {
        "id": "search",
        "label": "검색 결과",
        "count": 0,
        "collection": "search",
        "index_status": {
            "status": status["status"],
            "build_id": status["build_id"],
            "doc_count": status["doc_count"],
            "stale_reason": status.get("stale_reason"),
        },
    }
