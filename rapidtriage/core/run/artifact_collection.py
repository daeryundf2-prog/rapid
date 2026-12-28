"""Artifact providers on the bounded worker pool."""

from __future__ import annotations

import contextlib
import datetime as dt
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import (
    FIRST_COMPLETED,
    Executor,
    Future,
    ProcessPoolExecutor,
    ThreadPoolExecutor,
    wait,
)
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any, NamedTuple

from ..artifacts import (
    UNREADABLE_PARTIAL_STATUS,
    finalize_artifact_payload,
    materialize_artifact_payload,
    run_artifact_collection,
)
from ..artifacts.payload import IncompleteRecordStream, checked_artifact_records
from ..collection_scope import capture_provider_decoders, decoder_audit_fields
from ..collection_scope import scopes as collection_scopes
from ..docs import write_result
from ..files import MOBILE_INNER_DIR_NAME
from ..incremental import (
    EvidenceDeltaContext,
    NeedsSourceTree,
    media_delta_needs_source_tree,
    merge_delta_artifact_payload,
)
from ..input_root import InputRoot, derive_child_input_root
from ..native_engines import engine_statuses, package_source_identity
from ..rules import RuleSet
from .artifact_processes import cancel_events as artifact_cancel_events
from .artifact_processes import (
    collect_in_worker,
    forward_reports,
    merge_scope_records,
    slowest_first,
    worker_context,
    worker_process_count,
)
from .artifact_processes import init_worker as init_artifact_worker
from .artifact_processes import worker_state as artifact_worker_state
from .incremental_indexing import other_build_producer
from .parser_isolation import isolated_parser_error_payload
from .progress import RunProgress
from .scheduler import (
    artifact_scheduler_workers,
    build_parser_scheduler_manifest,
    build_scheduler_event,
)
from .stage_reuse import (
    artifact_output_ref,
    artifact_records_path,
    load_reusable_artifact_payload,
    output_decoder_history,
)

CollectionOutcome = tuple[dict[str, object], str, str, int]


class _QueuedKind(NamedTuple):
    """A provider waiting for a worker: ``mode`` is ``full``, or ``delta`` over the changed paths only."""

    mode: str
    kind: str
    path: Path
    previous: dict[str, object] | None


def collect_artifact_stages(
    input_root: InputRoot,
    kinds: Sequence[str],
    *,
    artifacts_dir: Path,
    resume: bool,
    rule_set: RuleSet | None,
    delta: EvidenceDeltaContext | None = None,
    progress: RunProgress | None = None,
    memory_check: Callable[..., None] | None = None,
    collector_options: Mapping[str, Mapping[str, object]] | None = None,
    reuse_bindings: Mapping[str, Mapping[str, str]] | None = None,
    evidence_entries: int = 0,
    memory_cap_bytes: int = 0,
) -> tuple[dict[str, tuple[dict[str, object], Path, bool, bool]], dict[str, object]]:
    """Collect artifact kinds on the bounded worker pool.

    Each kind streams its rows to ``artifacts/rapidtriage-artifacts-<kind>.jsonl``
    inside the worker and writes a small ``.json`` summary (summary,
    ``artifact_type_profiles``, a row preview, ``records_path``) as soon as
    it completes, so a later failure never loses finished provider outputs
    and no provider's full row list outlives its own collection. Reused
    payloads are already on disk and are not rewritten. ``progress``
    (optional) receives queued/running/terminal state per kind;
    ``memory_check`` runs after every provider and fails the run fast when
    it raises (memory cap). With ``reuse_bindings`` (``run_stage_reuse_bindings``)
    a stored output is reused only for the same evidence, input fingerprint
    and options, and every new output is stamped with its binding. Providers of
    large evidence (``evidence_entries`` files and folders, 0 for a small folder)
    run in as many worker processes as the PC's memory and ``memory_cap_bytes`` allow (:func:`worker_process_count`).
    """
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    stage = _ArtifactStage(
        input_root,
        kinds,
        artifacts_dir=artifacts_dir,
        rule_set=rule_set,
        delta=delta,
        progress=progress,
        memory_check=memory_check,
        collector_options=collector_options,
        reuse_bindings=reuse_bindings,
        evidence_entries=evidence_entries,
        memory_cap_bytes=memory_cap_bytes,
    )
    stage.reuse_or_queue(resume=resume)
    if stage.pending or stage.delta_pending:
        stage.collect_queued()
    scheduler_manifest = build_parser_scheduler_manifest(
        kinds=kinds,
        max_workers=stage.max_workers,
        events=stage.events,
        pending_count=len(stage.pending),
    )
    return stage.results, scheduler_manifest


class _ArtifactStage:
    """One pass over the run's artifact kinds: the queued, reused and finished ones."""

    def __init__(
        self,
        input_root: InputRoot,
        kinds: Sequence[str],
        *,
        artifacts_dir: Path,
        rule_set: RuleSet | None,
        delta: EvidenceDeltaContext | None,
        progress: RunProgress | None,
        memory_check: Callable[..., None] | None,
        collector_options: Mapping[str, Mapping[str, object]] | None,
        reuse_bindings: Mapping[str, Mapping[str, str]] | None,
        evidence_entries: int,
        memory_cap_bytes: int,
    ) -> None:
        self.input_root = input_root
        self.kinds = list(kinds)
        self.artifacts_dir = artifacts_dir
        self.rule_set = rule_set
        self.delta = delta
        self.progress = progress
        self.memory_check = memory_check
        self.reuse_bindings = reuse_bindings
        self.evidence_entries = evidence_entries
        self.memory_cap_bytes = memory_cap_bytes
        self.max_workers = artifact_scheduler_workers(kinds)
        self.options_by_kind = dict(collector_options or {})
        # R6 S2: adb backup inner databases are copied under the run output (never the evidence
        # tree); the marked ``mobile-inner`` folder is pruned from evidence rescans.
        mobile_options = dict(self.options_by_kind.get("mobile-export") or {})
        mobile_options.setdefault("inner_dir", artifacts_dir.parent / MOBILE_INNER_DIR_NAME)
        self.options_by_kind["mobile-export"] = mobile_options
        self.results: dict[str, tuple[dict[str, object], Path, bool, bool]] = {}
        self.events: list[dict[str, object]] = []
        self.pending: list[_QueuedKind] = []
        self.delta_pending: list[_QueuedKind] = []
        self.delta_input_root = input_root
        self.use_processes = False
        self.worker_started = False
        self.worker_rss: dict[int, int] = {}

    def reuse_or_queue(self, *, resume: bool) -> None:
        """Take over the stored outputs that still apply and queue every other kind."""
        delta, progress = self.delta, self.progress
        for kind in self.kinds:
            path = self.artifacts_dir / f"rapidtriage-artifacts-{kind}.json"
            binding = self._binding(kind)
            if delta is not None and binding is not None:
                binding = delta.previous_binding(binding)
            reusable = (
                load_reusable_artifact_payload(path, reuse_binding=binding)
                if (resume or delta is not None)
                else None
            )
            if reusable is not None and resume and delta is None and (progress is None or progress.task_should_run(kind)):
                # Whole-output reuse bypasses the delta merge. Check the saved
                # stream without materializing it or expanding profiles.
                try:
                    for _ in checked_artifact_records(reusable, payload_path=path, expand=False):
                        pass
                except IncompleteRecordStream as exc:
                    self._recollect_incomplete(_QueuedKind("full", kind, path, reusable), str(exc))
                    continue
                self.results[kind] = (reusable, path, True, False)
                if progress is not None:
                    progress.provider_reused(
                        kind,
                        artifact_count=artifact_payload_count(reusable),
                        output=artifact_output_ref(path),
                    )
                self._record_event(
                    kind, path, reusable, status="reused", reused=True, started_at=None, completed_at=None, duration_ms=0
                )
            elif reusable is not None and delta is not None and other_build_producer(reusable) is None and not (
                kind == "media-image" and media_delta_needs_source_tree(delta)
            ):
                # WHY: rows of two builds in one artifact output could not be told apart, so only this build's are merged.
                self.delta_pending.append(_QueuedKind("delta", kind, path, reusable))
            else:
                self.pending.append(_QueuedKind("full", kind, path, None))
        if delta is not None and self.delta_pending:
            self.delta_input_root = derive_child_input_root(self.input_root, delta.scope_root)
        # WHY: a delta run keeps threads: its evidence scope is the narrowed delta root, not the run's.
        processes = (
            0 if self.delta_pending
            else worker_process_count(
                len(self.pending), self.max_workers,
                evidence_entries=self.evidence_entries, memory_cap_bytes=self.memory_cap_bytes,
            )
        )
        if processes:
            self.use_processes, self.max_workers = True, processes

    def collect_queued(self) -> None:
        """Run the queued providers on the worker pool until every one has an output."""
        queue = list(self.pending)
        for item in self.delta_pending:
            if self.delta.scope_file_count:
                queue.append(item)
            else:
                # Removal-only merges bypass the worker queue and need its plan check too.
                if self.progress is not None and not self.progress.task_should_run(item.kind):
                    continue
                self._merge_delta(item, None, started_at=None, completed_at=None, duration_ms=0)
        if self.progress is not None:
            queue.sort(key=lambda item: self.progress.task_order(item.kind))
        if self.use_processes:
            queue.sort(key=lambda item: slowest_first(item.kind))
        while queue and self.use_processes:
            lost = self._drain_processes(queue, workers=self.max_workers)
            if lost and not self.worker_started:
                # WHY: a PC whose security software ends every worker process still gets its artifacts, on threads.
                self.use_processes = False
                queue = [*lost, *queue]
                break
            for item in lost:
                # WHY: a worker process that ended (a crash in a native decoder, no memory left) takes the whole
                # pool with it; each evidence provider that was running is collected again alone, which names the one at fault.
                if self._drain_processes([item], workers=1):
                    self._handle_failed(item, RuntimeError("the worker process of this collector ended unexpectedly"))
                    _remove_unfinished_rows(item.path)
        if queue:
            executor = ThreadPoolExecutor(
                max_workers=self.max_workers, thread_name_prefix="rapidtriage-artifact",
                initializer=collection_scopes.set, initargs=(collection_scopes.get(),),
            )
            self._drain(executor, queue, max_workers=self.max_workers)

    def _drain_processes(self, queue: list[_QueuedKind], *, workers: int) -> list[_QueuedKind]:
        """:meth:`_drain` on a pool of worker processes; the providers left without a result when a worker died."""
        spawn = worker_context()
        cancel_events = (
            artifact_cancel_events((item.kind for item in queue), spawn) if self.progress is not None else {}
        )
        reports = spawn.SimpleQueue()
        self.worker_rss.clear()
        executor = ProcessPoolExecutor(
            max_workers=workers, mp_context=spawn,
            initializer=init_artifact_worker, initargs=(artifact_worker_state(), cancel_events, reports),
        )
        lost = self._drain(executor, queue, max_workers=workers, cancel_events=cancel_events, reports=reports)
        self.worker_started |= forward_reports(reports, self.progress)
        return lost

    def _drain(
        self,
        executor: Executor,
        queue: list[_QueuedKind],
        *,
        max_workers: int,
        cancel_events: Mapping[str, Any] | None = None,
        reports: Any = None,
    ) -> list[_QueuedKind]:
        """Collect ``queue`` on ``executor`` and shut it down.

        Returns the providers that were running when a worker process died; the ones not submitted stay in ``queue``.
        """
        progress = self.progress
        cancel_events = cancel_events or {}
        futures: dict[Future, _QueuedKind] = {}
        lost: list[_QueuedKind] = []
        try:
            # Run plan (P2 §3.3 b): only ``max_workers`` providers are submitted
            # at a time and the next queued one when a worker frees up, so a
            # skip/cancel of a queued task lands before it is ever submitted.
            for _slot in range(max_workers):
                if not self._submit_next(executor, queue, futures):
                    break
            while futures:
                # A 1 s timeout keeps the main thread responsive to Ctrl+C on Windows.
                done, _not_done = wait(list(futures), timeout=1.0, return_when=FIRST_COMPLETED)
                if reports is not None:
                    self.worker_started |= forward_reports(reports, progress)
                for running in futures.values():
                    event = cancel_events.get(running.kind)
                    if event is not None and progress is not None and progress.task_cancel_requested(running.kind):
                        event.set()
                for future in done:
                    item = futures.pop(future)
                    if isinstance(future.exception(), BrokenProcessPool):
                        lost.append(item)
                        continue
                    self._handle_completed(future, item)
                    if not lost:
                        self._submit_next(executor, queue, futures)
        except BaseException:
            # Fail fast (e.g. memory cap): drop queued providers instead of
            # waiting for the whole pool; running workers finish on their own.
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        executor.shutdown(wait=True)
        return lost

    def _submit_next(self, executor: Executor, queue: list[_QueuedKind], futures: dict[Future, _QueuedKind]) -> bool:
        progress = self.progress
        while queue:
            item = queue.pop(0)
            if progress is not None and not progress.task_should_run(item.kind):
                continue  # skipped/cancelled before it started: never submitted
            if self.use_processes:
                try:
                    future = executor.submit(
                        collect_in_worker,
                        self.input_root,
                        kind=item.kind,
                        rule_set=self.rule_set,
                        records_path=artifact_records_path(item.path),
                        collector_options=dict(self.options_by_kind.get(item.kind) or {}) or None,
                    )
                except BrokenProcessPool:
                    queue.insert(0, item)
                    return False
                if progress is not None:
                    progress.provider_running(item.kind)
            else:
                future = executor.submit(
                    tracked_artifact_collection,
                    progress,
                    self._input_root_of(item),
                    kind=item.kind,
                    rule_set=self.rule_set,
                    records_path=artifact_records_path(item.path) if item.mode == "full" else None,
                    collector_options=self.options_by_kind.get(item.kind),
                )
            futures[future] = item
            return True
        return False

    def _handle_completed(self, future: Future, item: _QueuedKind) -> None:
        kind, progress = item.kind, self.progress
        try:
            outcome = future.result()
            if outcome is None:
                return  # the plan cancelled the task between submit and start
            if self.use_processes:
                outcome, scope_records = outcome
                self.worker_rss.update(scope_records["worker_rss"])
                merge_scope_records(scope_records)
            payload, started_at, completed_at, duration_ms = outcome
            status = "completed"
        except Exception as exc:
            payload, started_at, completed_at, duration_ms = _failed_collection(kind, self._input_root_of(item), exc)
            status = "error"
        if item.mode == "delta":
            if artifact_payload_cancelled(payload):
                # A cancelled delta collection leaves the previous complete output untouched.
                if progress is not None:
                    progress.provider_finished(kind, status="cancelled", artifact_count=0)
                return
            if status == "completed":
                self._merge_delta(
                    item, payload, started_at=started_at, completed_at=completed_at, duration_ms=duration_ms
                )
                return
            # Delta-scope collection failed; fall back to a full
            # collection so coverage is preserved (crash isolation).
            try:
                payload, started_at, completed_at, duration_ms = timed_artifact_collection(
                    self.input_root,
                    kind=kind,
                    rule_set=self.rule_set,
                    records_path=artifact_records_path(item.path),
                    collector_options=self.options_by_kind.get(kind),
                )
                status = "completed"
            except Exception as exc:
                payload, started_at, completed_at, duration_ms = _failed_collection(kind, self.input_root, exc)
        self._keep(item, payload, status, started_at=started_at, completed_at=completed_at, duration_ms=duration_ms)

    def _handle_failed(self, item: _QueuedKind, exc: Exception) -> None:
        payload, started_at, completed_at, duration_ms = _failed_collection(item.kind, self.input_root, exc)
        self._keep(item, payload, "error", started_at=started_at, completed_at=completed_at, duration_ms=duration_ms)

    def _keep(
        self,
        item: _QueuedKind,
        payload: dict[str, object],
        status: str,
        *,
        started_at: str | None,
        completed_at: str | None,
        duration_ms: int,
    ) -> None:
        """Store the finished collection of ``item`` and report it."""
        kind, progress = item.kind, self.progress
        self.results[kind] = (payload, item.path, False, False)
        # Persist each provider the moment it finishes (I4); the run does not
        # rewrite these files later. A cancelled provider's output holds the
        # rows written before the cancel (``cancelled-partial``).
        self._stamp_and_write(kind, payload, item.path)
        cancelled = artifact_payload_cancelled(payload)
        if progress is not None:
            count = artifact_payload_count(payload)
            summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
            ended = ("partial" if count else "cancelled") if cancelled else artifact_payload_progress_status(payload, status)
            progress.provider_finished(
                kind,
                status=ended,
                artifact_count=count,
                output=artifact_output_ref(item.path),
                parser_error_count=int(summary.get("parser_error_count") or 0),
                message=_failure_message(payload) if ended == "error" else "",
                stuck_thread=str(summary.get("provider_thread") or "") if summary.get("provider_stop_timeout") else None,
            )
        self._record_event(
            kind, item.path, payload, status="cancelled" if cancelled else status,
            started_at=started_at, completed_at=completed_at, duration_ms=duration_ms,
        )
        self._check_memory(kind)

    def _merge_delta(
        self,
        item: _QueuedKind,
        collected: Mapping[str, object] | None,
        *,
        started_at: str | None,
        completed_at: str | None,
        duration_ms: int,
    ) -> None:
        """Merge the rows collected from the changed paths into the previous complete output."""
        kind, path, previous = item.kind, item.path, item.previous
        try:
            prior_rows = materialize_artifact_payload(previous, payload_path=path)
            merged = merge_delta_artifact_payload(
                prior_rows,
                materialize_artifact_payload(collected) if collected is not None else None,
                delta=self.delta,
            )
        except (IncompleteRecordStream, NeedsSourceTree) as exc:
            self._recollect_incomplete(item, str(exc))
            return
        delta_counts = merged["incremental_delta"]
        merged["reused_decoder_history"] = (
            output_decoder_history(previous)
            if delta_counts["reused_record_count"] or delta_counts["reused_scope_independent_count"] else []
        )
        merged["decoder_history"] = collected.get("decoder_history", []) if collected else []
        merged = finalize_artifact_payload(merged, records_path=artifact_records_path(path))
        self.results[kind] = (merged, path, False, True)
        self._stamp_and_write(kind, merged, path)
        if self.progress is not None:
            self.progress.provider_finished(
                kind,
                status=artifact_payload_progress_status(merged, "completed"),
                artifact_count=artifact_payload_count(merged),
            )
        self._record_event(
            kind, path, merged, status="delta-merged", delta_merged=True,
            started_at=started_at, completed_at=completed_at, duration_ms=duration_ms,
        )
        self._check_memory(kind)

    def _recollect_incomplete(self, item: _QueuedKind, reason: str) -> None:
        # WHY: the old evidence rows are replaced only when the full collection succeeds. If it is partial too, it
        # publishes its own output and leaves the old pair intact.
        directory = Path(tempfile.mkdtemp(prefix=f"recollect-{item.kind}-", dir=item.path.parent))
        output = directory / item.path.name
        records = artifact_records_path(output)
        try:
            outcome = tracked_artifact_collection(
                self.progress, self.input_root, kind=item.kind, rule_set=self.rule_set,
                records_path=records, collector_options=self.options_by_kind.get(item.kind),
            )
        except Exception as exc:
            outcome = _failed_collection(item.kind, self.input_root, exc)
        if outcome is None:
            directory.rmdir()
            return
        payload, started, completed, duration = outcome
        payload.setdefault("collection_notes", []).append(reason)
        status = artifact_payload_progress_status(payload, "completed")
        if status == "completed" and not artifact_payload_cancelled(payload):
            output = item.path
            destination = artifact_records_path(output)
            records.replace(destination)
            payload["records_path"] = str(destination.resolve())
            directory.rmdir()
        else:
            payload["collection_notes"].append(f"재수집이 끝나지 않아 이전 부분 결과를 보존했습니다: {item.path}")
        self._keep(item._replace(path=output), payload, status, started_at=started, completed_at=completed, duration_ms=duration)

    def _input_root_of(self, item: _QueuedKind) -> InputRoot:
        return self.delta_input_root if item.mode == "delta" else self.input_root

    def _binding(self, kind: str) -> Mapping[str, str] | None:
        return self.reuse_bindings.get(f"artifacts-{kind}") if self.reuse_bindings is not None else None

    def _stamp_and_write(self, kind: str, payload: dict[str, object], path: Path) -> None:
        binding = self._binding(kind)
        if binding is not None:
            payload["stage_reuse"] = dict(binding)
        write_result(payload, path)

    def _record_event(
        self,
        kind: str,
        path: Path,
        payload: Mapping[str, object],
        *,
        status: str,
        started_at: str | None,
        completed_at: str | None,
        duration_ms: int,
        reused: bool = False,
        delta_merged: bool = False,
    ) -> None:
        order = self.kinds.index(kind)
        self.events.append(
            build_scheduler_event(
                kind=kind,
                output_path=path,
                status=status,
                reused=reused,
                delta_merged=delta_merged,
                queued_order=order,
                output_order=order,
                payload=payload,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
        )

    def _check_memory(self, kind: str) -> None:
        if self.memory_check is None:
            return
        stage = f"artifacts:{kind}"
        if self.worker_rss:
            self.memory_check(stage, sum(self.worker_rss.values()))
        else:
            self.memory_check(stage)


def _remove_unfinished_rows(path: Path) -> None:
    """Delete the temporary row files of a provider whose worker process could not do it."""
    records_path = artifact_records_path(path)
    for suffix in (".raw.tmp", ".tmp"):
        with contextlib.suppress(OSError):
            records_path.with_name(records_path.name + suffix).unlink(missing_ok=True)


def _failed_collection(kind: str, input_root: InputRoot, exc: Exception) -> CollectionOutcome:
    """``(payload, started_at, completed_at, duration_ms)`` of a provider that raised."""
    failed_at = dt.datetime.now(dt.timezone.utc).isoformat()
    return isolated_parser_error_payload(kind, input_root=input_root, exc=exc), failed_at, failed_at, 0


def tracked_artifact_collection(
    progress: RunProgress | None,
    input_root: InputRoot,
    *,
    kind: str,
    rule_set: RuleSet | None,
    records_path: Path | None = None,
    collector_options: Mapping[str, object] | None = None,
) -> CollectionOutcome | None:
    """Worker entry point: mark ``kind`` running when its thread starts.

    Returns ``None`` (nothing collected) when the run plan skipped or
    cancelled ``kind`` after it was submitted but before it started; a
    running collection gets the plan's cooperative cancel check and row
    counter.
    """
    if progress is None:
        return timed_artifact_collection(
            input_root,
            kind=kind,
            rule_set=rule_set,
            records_path=records_path,
            collector_options=collector_options,
        )
    if not progress.task_should_run(kind):
        return None
    progress.provider_running(kind)
    return timed_artifact_collection(
        input_root,
        kind=kind,
        rule_set=rule_set,
        records_path=records_path,
        collector_options=collector_options,
        check_cancel=progress.cancel_checker(kind),
        on_rows=progress.rows_reporter(kind),
        on_message=progress.message_reporter(kind),
    )


def artifact_payload_count(payload: Mapping[str, object]) -> int:
    summary = payload.get("summary")
    if isinstance(summary, Mapping):
        try:
            return int(summary.get("artifact_count") or 0)
        except (TypeError, ValueError):
            return 0
    return 0


def artifact_payload_cancelled(payload: Mapping[str, object]) -> bool:
    """The provider was cancelled through the run plan (rows before the cancel are kept)."""
    summary = payload.get("summary")
    return isinstance(summary, Mapping) and summary.get("collection_status") == "cancelled-partial"


def _failure_message(payload: Mapping[str, object]) -> str:
    """The error a collector that failed as a whole recorded last."""
    errors = payload.get("parser_errors")
    entry = errors[-1] if isinstance(errors, list) and errors else None
    return f"{entry.get('error_type')}: {entry.get('message')}"[:300] if isinstance(entry, Mapping) else ""


def artifact_payload_progress_status(payload: Mapping[str, object], status: str) -> str:
    """``error`` for scheduler errors and isolated collector failures, ``partial`` for a
    collection an unreadable path cut short after it had already found rows."""
    if status == "error":
        return "error"
    summary = payload.get("summary")
    collection_status = summary.get("collection_status") if isinstance(summary, Mapping) else None
    if collection_status == "failed-isolated":
        return "error"
    if collection_status == UNREADABLE_PARTIAL_STATUS:
        return "partial"
    return "completed"


def timed_artifact_collection(
    input_root: InputRoot,
    *,
    kind: str,
    rule_set: RuleSet | None,
    records_path: Path | None = None,
    collector_options: Mapping[str, object] | None = None,
    check_cancel: Callable[[], bool] | None = None,
    on_rows: Callable[[int], None] | None = None,
    on_message: Callable[[str], None] | None = None,
) -> CollectionOutcome:
    start = time.perf_counter()
    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    # use_cache=False: the manifest stage reuses this payload's summary, so
    # nothing needs the provider's full row list after it is streamed out.
    with capture_provider_decoders() as counts:
        payload = run_artifact_collection(
            input_root,
            kind=kind,
            rule_set=rule_set,
            records_path=records_path,
            collector_options=dict(collector_options) if collector_options else None,
            use_cache=False,
            check_cancel=check_cancel,
            on_rows=on_rows,
            on_message=on_message,
        )
    fields = decoder_audit_fields(counts)
    # WHY: store the observations with the provider output before its checkpoint can be reused,
    # so a resumed run keeps their provenance.
    history = []
    if fields:
        for status in engine_statuses():
            role = str(status["engine"])
            if role in fields:
                history.append({
                    "engine": role,
                    "collected_at": started_at,
                    "package_source_sha256": package_source_identity()["package_source_sha256"],
                    "selected": status["active"],
                    "sha256": status["sha256"],
                    **fields[role],
                })
    payload["decoder_history"] = history
    completed_at = dt.datetime.now(dt.timezone.utc).isoformat()
    duration_ms = max(0, int((time.perf_counter() - start) * 1000))
    return payload, started_at, completed_at, duration_ms
