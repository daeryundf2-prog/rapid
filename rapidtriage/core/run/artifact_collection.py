"""Artifact providers on the bounded worker pool."""

from __future__ import annotations

import datetime as dt
import multiprocessing
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import (
    FIRST_COMPLETED,
    ProcessPoolExecutor,
    ThreadPoolExecutor,
    wait,
)
from pathlib import Path

from ..artifacts import (
    UNREADABLE_PARTIAL_STATUS,
    finalize_artifact_payload,
    materialize_artifact_payload,
    run_artifact_collection,
)
from ..collection_scope import capture_provider_decoders, decoder_audit_fields
from ..collection_scope import scopes as collection_scopes
from ..docs import write_result
from ..files import MOBILE_INNER_DIR_NAME
from ..incremental import (
    EvidenceDeltaContext,
    media_delta_needs_source_tree,
    merge_delta_artifact_payload,
)
from ..input_root import InputRoot, derive_child_input_root
from ..native_engines import engine_statuses, package_source_identity
from ..rules import RuleSet
from .artifact_processes import (
    artifact_processes_enabled,
    collect_in_worker,
    merge_scope_records,
)
from .artifact_processes import cancel_events as artifact_cancel_events
from .artifact_processes import init_worker as init_artifact_worker
from .artifact_processes import worker_state as artifact_worker_state
from .incremental_indexing import stage_reuse_binding_matches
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


def collect_artifact_stages(
    input_root: InputRoot,
    kinds: Sequence[str],
    *,
    artifacts_dir: Path,
    resume: bool,
    rule_set: RuleSet | None,
    delta: EvidenceDeltaContext | None = None,
    progress: RunProgress | None = None,
    memory_check: Callable[[str], None] | None = None,
    collector_options: Mapping[str, Mapping[str, object]] | None = None,
    reuse_bindings: Mapping[str, Mapping[str, str]] | None = None,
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
    and options, and every new output is stamped with its binding.
    """
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, tuple[dict[str, object], Path, bool, bool]] = {}
    pending: list[tuple[str, Path]] = []
    delta_pending: list[tuple[str, Path, dict[str, object]]] = []
    events: list[dict[str, object]] = []
    output_order = list(kinds)
    max_workers = artifact_scheduler_workers(kinds)
    options_by_kind = dict(collector_options or {})
    # R6 S2: adb backup inner databases are copied under the run output (never the evidence
    # tree); the marked ``mobile-inner`` folder is pruned from evidence rescans.
    mobile_options = dict(options_by_kind.get("mobile-export") or {})
    mobile_options.setdefault("inner_dir", artifacts_dir.parent / MOBILE_INNER_DIR_NAME)
    options_by_kind["mobile-export"] = mobile_options

    def binding_for(kind: str) -> Mapping[str, str] | None:
        return reuse_bindings.get(f"artifacts-{kind}") if reuse_bindings is not None else None

    def stamp(kind: str, payload: dict[str, object]) -> None:
        binding = binding_for(kind)
        if binding is not None:
            payload["stage_reuse"] = dict(binding)

    for kind in kinds:
        artifact_path = artifacts_dir / f"rapidtriage-artifacts-{kind}.json"
        binding = binding_for(kind)
        reusable = (
            load_reusable_artifact_payload(artifact_path, reuse_binding=binding)
            if (resume or delta is not None)
            else None
        )
        same_input = reusable is not None and (binding is None or stage_reuse_binding_matches(reusable, binding))
        if same_input and resume and (progress is None or progress.task_should_run(kind)):
            results[kind] = (reusable, artifact_path, True, False)
            if progress is not None:
                progress.provider_reused(
                    kind,
                    artifact_count=artifact_payload_count(reusable),
                    output=artifact_output_ref(artifact_path),
                )
            events.append(
                build_scheduler_event(
                    kind=kind,
                    output_path=artifact_path,
                    status="reused",
                    reused=True,
                    queued_order=output_order.index(kind),
                    output_order=output_order.index(kind),
                    payload=reusable,
                    started_at=None,
                    completed_at=None,
                    duration_ms=0,
                )
            )
        elif reusable is not None and delta is not None and not (
            kind == "media-image" and media_delta_needs_source_tree(delta)
        ):
            delta_pending.append((kind, artifact_path, reusable))
        else:
            pending.append((kind, artifact_path))

    def check_memory(kind: str) -> None:
        if memory_check is not None:
            memory_check(f"artifacts:{kind}")

    def record_delta_merge(
        kind: str,
        artifact_path: Path,
        previous: Mapping[str, object],
        delta_payload: Mapping[str, object] | None,
        *,
        started_at: str | None,
        completed_at: str | None,
        duration_ms: int,
    ) -> None:
        assert delta is not None
        merged = merge_delta_artifact_payload(
            materialize_artifact_payload(previous, payload_path=artifact_path),
            materialize_artifact_payload(delta_payload) if delta_payload is not None else None,
            delta=delta,
        )
        delta_counts = merged["incremental_delta"]
        merged["reused_decoder_history"] = (
            output_decoder_history(previous)
            if delta_counts["reused_record_count"] or delta_counts["reused_scope_independent_count"] else []
        )
        merged["decoder_history"] = delta_payload.get("decoder_history", []) if delta_payload else []
        merged = finalize_artifact_payload(merged, records_path=artifact_records_path(artifact_path))
        results[kind] = (merged, artifact_path, False, True)
        stamp(kind, merged)
        write_result(merged, artifact_path)
        if progress is not None:
            progress.provider_finished(
                kind,
                status=artifact_payload_progress_status(merged, "completed"),
                artifact_count=artifact_payload_count(merged),
            )
        events.append(
            build_scheduler_event(
                kind=kind,
                output_path=artifact_path,
                status="delta-merged",
                reused=False,
                delta_merged=True,
                queued_order=output_order.index(kind),
                output_order=output_order.index(kind),
                payload=merged,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
        )
        check_memory(kind)

    scope_input_root = (
        derive_child_input_root(input_root, delta.scope_root) if delta is not None and delta_pending else input_root
    )

    # WHY: providers are CPU-bound Python sharing one interpreter lock on threads; a delta run keeps
    # threads (its scope is the narrowed delta root, not the run's evidence index).
    use_processes = artifact_processes_enabled() and not delta_pending

    def handle_completed(future: object, mode: str, kind: str, artifact_path: Path, previous: object) -> None:
        try:
            outcome = future.result()  # type: ignore[attr-defined]
            if outcome is None:
                return  # the plan cancelled the task between submit and start
            if use_processes:
                outcome, scope_records = outcome
                merge_scope_records(scope_records)
            payload, started_at, completed_at, duration_ms = outcome
            status = "completed"
        except Exception as exc:
            started_at = dt.datetime.now(dt.timezone.utc).isoformat()
            completed_at = started_at
            duration_ms = 0
            payload = isolated_parser_error_payload(
                kind,
                input_root=scope_input_root if mode == "delta" else input_root,
                exc=exc,
            )
            status = "error"
        cancelled = artifact_payload_cancelled(payload)
        if mode == "delta" and status == "completed" and not cancelled and delta is not None:
            record_delta_merge(
                kind,
                artifact_path,
                previous if isinstance(previous, dict) else {},
                payload,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
            return
        if mode == "delta" and cancelled:
            # A cancelled delta collection leaves the previous complete output untouched.
            if progress is not None:
                progress.provider_finished(kind, status="cancelled", artifact_count=0)
            return
        if mode == "delta" and status == "error" and delta is not None:
            # Delta-scope collection failed; fall back to a full
            # collection so coverage is preserved (crash isolation).
            try:
                payload, started_at, completed_at, duration_ms = timed_artifact_collection(
                    input_root,
                    kind=kind,
                    rule_set=rule_set,
                    records_path=artifact_records_path(artifact_path),
                    collector_options=options_by_kind.get(kind),
                )
                status = "completed"
            except Exception as exc:
                started_at = dt.datetime.now(dt.timezone.utc).isoformat()
                completed_at = started_at
                duration_ms = 0
                payload = isolated_parser_error_payload(kind, input_root=input_root, exc=exc)
                status = "error"
        results[kind] = (payload, artifact_path, False, False)
        # Persist each provider the moment it finishes (I4); the run does not
        # rewrite these files later. A cancelled provider's output holds the
        # rows written before the cancel (``cancelled-partial``).
        stamp(kind, payload)
        write_result(payload, artifact_path)
        cancelled = artifact_payload_cancelled(payload)
        if progress is not None:
            count = artifact_payload_count(payload)
            summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
            progress.provider_finished(
                kind,
                status=("partial" if count else "cancelled") if cancelled else artifact_payload_progress_status(payload, status),
                artifact_count=count,
                output=artifact_output_ref(artifact_path),
                parser_error_count=int(summary.get("parser_error_count") or 0),
                stuck_thread=str(summary.get("provider_thread") or "") if summary.get("provider_stop_timeout") else None,
            )
        events.append(
            build_scheduler_event(
                kind=kind,
                output_path=artifact_path,
                status="cancelled" if cancelled else status,
                reused=False,
                queued_order=output_order.index(kind),
                output_order=output_order.index(kind),
                payload=payload,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
        )
        check_memory(kind)

    if pending or delta_pending:
        spawn = multiprocessing.get_context("spawn")
        cancel_events = (
            artifact_cancel_events((kind for kind, _path in pending), spawn)
            if use_processes and progress is not None
            else {}
        )
        executor = (
            ProcessPoolExecutor(
                max_workers=max_workers, mp_context=spawn,
                initializer=init_artifact_worker, initargs=(artifact_worker_state(), cancel_events),
            )
            if use_processes
            else ThreadPoolExecutor(
                max_workers=max_workers, thread_name_prefix="rapidtriage-artifact",
                initializer=collection_scopes.set, initargs=(collection_scopes.get(),),
            )
        )
        try:
            futures: dict[object, tuple[str, str, Path, object]] = {}
            # Run plan (P2 §3.3 b): only ``max_workers`` providers are submitted
            # at a time and the next queued one when a worker frees up, so a
            # skip/cancel of a queued task lands before it is ever submitted.
            queue: list[tuple[str, str, Path, object]] = [("full", kind, path, None) for kind, path in pending]
            if delta is not None:
                for kind, artifact_path, previous in delta_pending:
                    if delta.scope_file_count:
                        queue.append(("delta", kind, artifact_path, previous))
                    else:
                        # Removal-only delta: no scope files to recollect.
                        record_delta_merge(
                            kind,
                            artifact_path,
                            previous,
                            None,
                            started_at=None,
                            completed_at=None,
                            duration_ms=0,
                        )
            if progress is not None:
                queue.sort(key=lambda item: progress.task_order(item[1]))

            def submit_next() -> bool:
                while queue:
                    mode, kind, artifact_path, previous = queue.pop(0)
                    if progress is not None and not progress.task_should_run(kind):
                        continue  # skipped/cancelled before it started: never submitted
                    if use_processes:
                        if progress is not None:
                            progress.provider_running(kind)
                        future = executor.submit(
                            collect_in_worker,
                            input_root,
                            kind=kind,
                            rule_set=rule_set,
                            records_path=artifact_records_path(artifact_path),
                            collector_options=dict(options_by_kind.get(kind) or {}) or None,
                        )
                        futures[future] = (mode, kind, artifact_path, previous)
                        return True
                    future = executor.submit(
                        tracked_artifact_collection,
                        progress,
                        scope_input_root if mode == "delta" else input_root,
                        kind=kind,
                        rule_set=rule_set,
                        records_path=artifact_records_path(artifact_path) if mode == "full" else None,
                        collector_options=options_by_kind.get(kind),
                    )
                    futures[future] = (mode, kind, artifact_path, previous)
                    return True
                return False

            for _slot in range(max_workers):
                if not submit_next():
                    break
            while futures:
                # A 1 s timeout keeps the main thread responsive to Ctrl+C on Windows.
                done, _not_done = wait(list(futures), timeout=1.0, return_when=FIRST_COMPLETED)
                for _mode, running_kind, _path, _previous in futures.values():
                    event = cancel_events.get(running_kind)
                    if event is not None and progress is not None and progress.task_cancel_requested(running_kind):
                        event.set()
                for future in done:
                    mode, kind, artifact_path, previous = futures.pop(future)
                    handle_completed(future, mode, kind, artifact_path, previous)
                    submit_next()
        except BaseException:
            # Fail fast (e.g. memory cap): drop queued providers instead of
            # waiting for the whole pool; running workers finish on their own.
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        executor.shutdown(wait=True)
    scheduler_manifest = build_parser_scheduler_manifest(
        kinds=kinds,
        max_workers=max_workers,
        events=events,
        pending_count=len(pending),
    )
    return results, scheduler_manifest


def tracked_artifact_collection(
    progress: RunProgress | None,
    input_root: InputRoot,
    *,
    kind: str,
    rule_set: RuleSet | None,
    records_path: Path | None = None,
    collector_options: Mapping[str, object] | None = None,
) -> tuple[dict[str, object], str, str, int] | None:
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
) -> tuple[dict[str, object], str, str, int]:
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
