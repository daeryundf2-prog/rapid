"""Kind lookup, worker pool, analysis runner and reads of stored analysis rows."""

from __future__ import annotations

import datetime as dt
import queue
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from pydantic import ValidationError

from ....core.analysis_state import STATE_FILE_NAME, read_analysis_state
from ....core.run.plan import utc_now
from ....core.triage_rules.engine import SUMMARY_FILE_NAME
from ..helpers import read_json_object
from .context import AnalysisContext, AnalysisSpec, new_progress, refresh_percent
from .scope import RunScope
from .state import (
    ACTIVE_STATUSES,
    ALREADY_RUNNING_MESSAGE,
    ANALYSIS_ID_PATTERN,
    ANALYSIS_MAX_WORKERS,
    ANALYSIS_STATE_VERSION,
    HEARTBEAT_INTERVAL_SECONDS,
    LOGGER,
    RESTART_MESSAGE,
    ROWS_FILE_NAME,
    AnalysisCancelled,
    AnalysisFailure,
    analyses_root,
    analysis_directory,
    elapsed_seconds,
    orphan_reason,
    public_state,
)
from .validation_errors import korean_validation_errors


def kind_registry() -> Mapping[str, AnalysisSpec]:
    from ..analysis_kinds import KIND_RUNNERS

    return KIND_RUNNERS


def get_spec(kind: str) -> AnalysisSpec:
    registry = kind_registry()
    spec = registry.get(kind)
    if spec is None:
        raise HTTPException(
            status_code=400,
            detail=f"지원하지 않는 분석 종류입니다: {kind!r} (가능: {', '.join(sorted(registry))})",
        )
    return spec


class DaemonWorkerPool:
    """Minimal executor on daemon threads (interpreter exit never waits for an analysis)."""

    def __init__(self, max_workers: int, name: str) -> None:
        self._max_workers = max_workers
        self._name = name
        self._queue: queue.Queue[tuple[Callable[..., None], tuple[object, ...]] | None] = queue.Queue()
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._shutdown = False

    def submit(self, fn: Callable[..., None], *args: object) -> None:
        with self._lock:
            if self._shutdown:
                raise RuntimeError("analysis worker pool is shut down")
            self._queue.put((fn, args))
            if len(self._threads) < self._max_workers:
                thread = threading.Thread(target=self._work, name=f"{self._name}-{len(self._threads)}", daemon=True)
                self._threads.append(thread)
                thread.start()

    def _work(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            fn, args = item
            try:
                fn(*args)
            except Exception:  # pragma: no cover - _execute handles its own errors
                LOGGER.exception("analysis worker task failed")

    def drop_queued(self, predicate: Callable[[tuple[object, ...]], bool]) -> list[tuple[object, ...]]:
        """Remove the queued (never started) tasks whose args match ``predicate``; return their args."""
        dropped: list[tuple[object, ...]] = []
        kept: list[tuple[Callable[..., None], tuple[object, ...]] | None] = []
        with self._lock:
            while True:
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                if item is not None and predicate(item[1]):
                    dropped.append(item[1])
                else:
                    kept.append(item)
            for item in kept:
                self._queue.put(item)
        return dropped

    def shutdown(self, *, wait: bool = False, cancel_futures: bool = False) -> list[tuple[object, ...]]:
        """Stop accepting work; with ``cancel_futures`` return the queued (never started) tasks' args."""
        dropped: list[tuple[object, ...]] = []
        with self._lock:
            self._shutdown = True
            if cancel_futures:
                while True:
                    try:
                        item = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if item is not None:
                        dropped.append(item[1])
            for _thread in self._threads:
                self._queue.put(None)
            threads = list(self._threads)
        if wait:
            for thread in threads:
                thread.join()
        return dropped


class AnalysisRunner:
    """Process-wide worker pool and registry of the analyses this process runs."""

    def __init__(self, *, max_workers: int = ANALYSIS_MAX_WORKERS) -> None:
        self._max_workers = max_workers
        self._pool: DaemonWorkerPool | None = None
        self._lock = threading.Lock()
        self._active: dict[tuple[str, str], AnalysisContext] = {}
        self._heartbeat: threading.Thread | None = None

    def _get_pool(self) -> DaemonWorkerPool:
        if self._pool is None:
            self._pool = DaemonWorkerPool(self._max_workers, "rapidtriage-analysis")
        if self._heartbeat is None or not self._heartbeat.is_alive():
            self._heartbeat = threading.Thread(target=self._beat, name="rapidtriage-analysis-heartbeat", daemon=True)
            self._heartbeat.start()
        return self._pool

    def _beat(self) -> None:
        while True:
            time.sleep(HEARTBEAT_INTERVAL_SECONDS)
            with self._lock:
                contexts = list(self._active.values())
            for context in contexts:
                context.write_state()

    # -- read side ------------------------------------------------------------

    @staticmethod
    def _key(output_dir: Path, analysis_id: str) -> tuple[str, str]:
        return (str(Path(output_dir).resolve()), analysis_id)

    def _context(self, output_dir: Path, analysis_id: str) -> AnalysisContext | None:
        with self._lock:
            return self._active.get(self._key(output_dir, analysis_id))

    def load_state(self, output_dir: Path, analysis_id: str) -> dict[str, object] | None:
        """Current state (live when running here); orphaned active states are served as failed, never rewritten."""
        context = self._context(output_dir, analysis_id)
        if context is not None:
            return context.snapshot()
        state = read_analysis_state(analyses_root(output_dir) / analysis_id / STATE_FILE_NAME)
        if state is None or state.get("status") not in ACTIVE_STATUSES:
            return state
        context = self._context(output_dir, analysis_id)  # registered while we read
        if context is not None:
            return context.snapshot()
        reason = orphan_reason(state.get("_owner"))
        if reason is None:
            return state  # another live server process owns it
        owner = state.get("_owner") if isinstance(state.get("_owner"), Mapping) else {}
        heartbeat = owner.get("heartbeat_at") if isinstance(owner, Mapping) else None
        finished = (
            dt.datetime.fromtimestamp(float(heartbeat), dt.timezone.utc).isoformat()
            if isinstance(heartbeat, (int, float))
            else None
        )
        return {
            **state,
            "status": "failed",
            "error": RESTART_MESSAGE,
            "interrupted_reason": reason,
            "finished_at": finished,
            "elapsed_s": elapsed_seconds(state.get("started_at"), finished),
        }

    def list_states(self, output_dir: Path) -> list[dict[str, object]]:
        root = analyses_root(output_dir)
        states: list[dict[str, object]] = []
        try:
            children = [child for child in root.iterdir() if child.is_dir()]
        except OSError:
            return []
        for child in children:
            if not ANALYSIS_ID_PATTERN.fullmatch(child.name):
                continue
            state = self.load_state(output_dir, child.name)
            if state is not None:
                states.append(state)
        states.sort(key=lambda item: (str(item.get("created_at") or ""), str(item.get("analysis_id") or "")), reverse=True)
        return states

    def latest(self, output_dir: Path, kinds: Iterable[str], *, status: str | None = None) -> dict[str, object] | None:
        wanted = set(kinds)
        for state in self.list_states(output_dir):
            if state.get("kind") in wanted and (status is None or state.get("status") == status):
                return state
        return None

    # -- write side -----------------------------------------------------------

    def _busy(self, output_key: str, kind: str) -> bool:
        """Any registered context of this kind (incl. one whose cancel is still pending)."""
        return any(key[0] == output_key and ctx.spec.kind == kind for key, ctx in self._active.items())

    def submit(
        self,
        scope: RunScope,
        kind: str,
        raw_options: Mapping[str, object] | None,
        *,
        owner: object | None = None,
        requested_by: str | None = None,
        origin: AnalysisContext | None = None,
    ) -> dict[str, object]:
        """Queue one analysis; ``owner`` scopes it to that app's ``shutdown(owner=...)``.

        ``requested_by`` records the web actor. A follow-up with ``origin`` inherits its
        owner and is admitted only while that context is registered and not shutting down.
        """
        spec = get_spec(kind)
        try:
            options = spec.options_model.model_validate(dict(raw_options or {}))
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=korean_validation_errors(exc, spec.field_labels)) from exc
        output_key = str(scope.output_dir.resolve())
        with self._lock:
            if self._busy(output_key, kind):
                raise HTTPException(status_code=409, detail=ALREADY_RUNNING_MESSAGE)
        stored_options = spec.prepare(options, scope) if spec.prepare is not None else options.model_dump()
        with self._lock:
            if origin is not None:
                origin_key = (output_key, str(origin.state["analysis_id"]))
                if self._active.get(origin_key) is not origin or origin._shutdown_requested:
                    raise HTTPException(status_code=409, detail="종료 중인 분석의 후속 작업은 시작할 수 없습니다")
                owner = origin.owner
            if self._busy(output_key, kind):
                raise HTTPException(status_code=409, detail=ALREADY_RUNNING_MESSAGE)
            analysis_id = f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
            directory = analyses_root(scope.output_dir) / analysis_id
            directory.mkdir(parents=True, exist_ok=False)
            state: dict[str, object] = {
                "version": ANALYSIS_STATE_VERSION,
                "analysis_id": analysis_id,
                "run_id": scope.run_id,
                "kind": kind,
                "label": spec.label,
                "status": "queued",
                "options": stored_options,
                "created_at": utc_now(),
                "requested_by": requested_by,
                "started_at": None,
                "finished_at": None,
                "elapsed_s": None,
                "cancel_requested_at": None,
                "progress": new_progress(spec.unit),
                "row_count": 0,
                "output_dir": str(directory),
                "rows_path": str(directory / ROWS_FILE_NAME),
                "summary": {},
                "error": None,
            }
            context = AnalysisContext(
                scope=scope, spec=spec, state=state, directory=directory, options=options, owner=owner
            )
            # Stored (normalized) options win over the raw model for runners.
            context.options = spec.options_model.model_validate(stored_options)
            key = (output_key, analysis_id)
            self._active[key] = context  # registered before the file exists: readers never see an orphan
            failure: Exception | None = None
            try:
                context.rows_path.touch()
                context.write_state()
                snapshot = context.snapshot()
                pool = self._get_pool()
            except Exception as exc:  # never leave a registration nobody will run
                failure = exc
                self._active.pop(key, None)
        if failure is None:
            try:
                pool.submit(self._execute, key, context)
            except Exception as exc:  # pool shut down concurrently, thread start failed, ...
                failure = exc
                with self._lock:
                    self._active.pop(key, None)
        if failure is not None:
            LOGGER.warning("analysis %s could not be started: %s", analysis_id, failure)
            self._finish(context, error=f"분석 실행기를 시작할 수 없습니다: {failure}")
            return context.snapshot()
        return snapshot

    def cancel(self, output_dir: Path, analysis_id: str, *, by: str | None = None) -> dict[str, object] | None:
        """Request cancellation; the status turns ``cancelled`` once the runner has stopped.

        ``by`` (the server's actor) is recorded as ``cancel_requested_by``."""
        context = self._context(output_dir, analysis_id)
        if context is None:
            return self.load_state(output_dir, analysis_id)
        context.cancel_event.set()
        with context.lock:
            if context.state.get("status") in ACTIVE_STATUSES and not context.state.get("cancel_requested_at"):
                context.state["cancel_requested_at"] = utc_now()
                context.state["cancel_requested_by"] = by
                context._progress()["message"] = "취소 요청됨 · 현재 단위가 끝나면 멈춥니다"
            queued = context.state.get("status") == "queued"
        if queued:
            # Never started: take it off the queue and end it now (no worker to wait for).
            with self._lock:
                pool = self._pool
            dropped = pool.drop_queued(lambda args: len(args) > 1 and args[1] is context) if pool is not None else []
            if dropped:
                self._finish(context, error=None)
                with self._lock:
                    self._active.pop(self._key(output_dir, analysis_id), None)
                return context.snapshot()
        context.write_state()
        return context.snapshot()

    def shutdown(self, *, owner: object | None = None) -> None:
        """App shutdown: cancel active analyses and drop queued ones, which end ``cancelled``.

        With ``owner`` only that app's analyses are touched and the shared pool
        keeps serving other apps; without it every analysis is cancelled and the
        pool stops (it restarts lazily on the next submit).
        """
        with self._lock:
            contexts = [ctx for ctx in self._active.values() if owner is None or ctx.owner is owner]
            pool = self._pool
            if owner is None:
                self._pool = None
            for context in contexts:
                context._shutdown_requested = True
                context.cancel_event.set()
        if pool is None:
            dropped: list[tuple[object, ...]] = []
        elif owner is None:
            dropped = pool.shutdown(wait=False, cancel_futures=True)
        else:
            mine = {id(ctx) for ctx in contexts}
            dropped = pool.drop_queued(lambda args: len(args) > 1 and id(args[1]) in mine)
        for args in dropped:
            key, context = args[0], args[1]
            if isinstance(context, AnalysisContext):
                self._finish(context, error=None)
                with self._lock:
                    self._active.pop(key, None)  # type: ignore[arg-type]

    def _execute(self, key: tuple[str, str], context: AnalysisContext) -> None:
        error: str | None = None
        try:
            if context.cancel_event.is_set():
                raise AnalysisCancelled()
            with context.lock:
                context.state["status"] = "running"
                context.state["started_at"] = utc_now()
            context.write_state()
            context.open_rows()
            context.spec.run(context)
        except AnalysisCancelled:
            pass
        except AnalysisFailure as exc:
            error = str(exc)
        except HTTPException as exc:
            error = str(exc.detail)
        except Exception as exc:  # a runner bug must still end in a terminal state
            LOGGER.exception("analysis %s failed", key)
            error = f"분석 중 오류가 발생했습니다: {type(exc).__name__}: {exc}"
        finally:
            try:
                context.close_rows()
                self._finish(context, error=error)
            finally:
                with self._lock:
                    self._active.pop(key, None)

    @staticmethod
    def _finish(context: AnalysisContext, *, error: str | None) -> None:
        with context.lock:
            context._flush_rows_locked()
            state = context.state
            now = utc_now()
            progress = context._progress()
            if context.cancel_event.is_set() and context._rows_error is None:
                state["status"] = "cancelled"
                progress["message"] = "취소됨"
                refresh_percent(progress)
            elif error is not None or context._rows_error is not None:
                state["status"] = "failed"
                state["error"] = context._rows_error or error
                refresh_percent(progress)
            else:
                state["status"] = "completed"
                if progress.get("total") is None:
                    progress["total"] = progress.get("done") or 0
                refresh_percent(progress, finished=True)
                if not progress.get("message"):
                    progress["message"] = "완료"
            state["finished_at"] = now
            state["elapsed_s"] = elapsed_seconds(state.get("started_at"), now)
            if not context.write_state(terminal=True):
                state["status"] = "failed"
                state["row_count"] = context._saved_row_count
                message = "분석 종료 상태를 저장하지 못했습니다"
                state["error"] = state.get("error") or message
                progress["message"] = message
                refresh_percent(progress)
                return
        run_terminal_hooks(context)


TERMINAL_HOOKS: list[Callable[[AnalysisContext], None]] = []


def run_terminal_hooks(context: AnalysisContext) -> None:
    """Notify after saving the checkpoint. Callbacks that submit jobs must supply ``origin=context``."""
    for hook in TERMINAL_HOOKS:
        try:
            hook(context)
        except Exception:  # a hook never changes the analysis outcome
            LOGGER.exception("analysis terminal hook failed for %s", context.state.get("analysis_id"))


ANALYSIS_RUNNER = AnalysisRunner()


def analysis_payload(output_dir: Path, analysis_id: str) -> dict[str, Any]:
    state = ANALYSIS_RUNNER.load_state(output_dir, analysis_directory(output_dir, analysis_id).name)
    if state is None:
        raise HTTPException(status_code=404, detail="분석을 찾을 수 없습니다")
    return public_state(state)


def read_analysis_rows(
    output_dir: Path, analysis_id: str, record_indices: Iterable[int]
) -> tuple[dict[str, object] | None, dict[int, dict[str, object]]]:
    """``(state, {record_index: row})`` for an analysis of this run output (one forward pass).

    Only records before the flushed ``row_count`` are read (never a line a
    running analysis is still writing). ``state`` is ``None`` when the analysis
    does not exist under ``output_dir``.
    """
    from ..jsonl_records import iter_jsonl_records

    if not ANALYSIS_ID_PATTERN.fullmatch(analysis_id or ""):
        return None, {}
    state = ANALYSIS_RUNNER.load_state(output_dir, analysis_id)
    if state is None:
        return None, {}
    row_count = int(state.get("row_count") or 0)
    wanted = sorted({index for index in record_indices if 0 <= index < row_count})
    rows: dict[int, dict[str, object]] = {}
    if not wanted:
        return state, rows
    targets = set(wanted)
    try:
        for index, _offset, row, _line in iter_jsonl_records(analyses_root(output_dir) / analysis_id / ROWS_FILE_NAME, start=wanted[0]):
            if index > wanted[-1]:
                break
            if index in targets and isinstance(row, dict):
                rows[index] = row
    except OSError:
        pass
    return state, rows


def read_analysis_row(
    output_dir: Path, analysis_id: str, record_index: int
) -> tuple[dict[str, object], dict[str, object]] | None:
    """``(state, row)`` of one record of an analysis of this run output, or ``None``."""
    state, rows = read_analysis_rows(output_dir, analysis_id, [record_index])
    row = rows.get(record_index)
    return (state, row) if state is not None and row is not None else None


JOINABLE_STATUSES = frozenset({"completed", "partial"})


def _moment(value: object) -> dt.datetime:
    try:
        moment = dt.datetime.fromisoformat(str(value))
    except ValueError:
        return dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    return moment if moment.tzinfo else moment.replace(tzinfo=dt.timezone.utc)


def completed_sets(output_dir: Path, kind: str, *, required_file: str | None = None) -> list[dict[str, object]]:
    """``{analysis_id, source, directory, generated_at, summary}`` per completed analysis of ``kind`` with a usable
    ``summary.json`` (and ``required_file``), newest first.

    The directory comes from the validated analysis id (never from a path in a state file).
    """
    found: list[dict[str, object]] = []
    root = analyses_root(output_dir)
    for state in ANALYSIS_RUNNER.list_states(output_dir):
        analysis_id = str(state.get("analysis_id") or "")
        if state.get("kind") != kind or state.get("status") != "completed" or not ANALYSIS_ID_PATTERN.fullmatch(analysis_id):
            continue
        directory = root / analysis_id
        summary = read_json_object(directory / SUMMARY_FILE_NAME)
        if summary is None or summary.get("status") not in JOINABLE_STATUSES:
            continue
        if required_file is not None and not (directory / required_file).is_file():
            continue
        options = state.get("options") if isinstance(state.get("options"), Mapping) else {}
        found.append(
            {
                "analysis_id": analysis_id,
                "source": "run-stage" if options.get("source") == "run-stage" else "analysis",
                "directory": directory,
                "generated_at": state.get("finished_at") or summary.get("generated_at"),
                "summary": summary,
            }
        )
    found.sort(key=lambda item: _moment(item.get("generated_at")), reverse=True)
    return found
