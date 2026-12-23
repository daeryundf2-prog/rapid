"""Artifact providers in worker processes.

The providers of the artifacts stage are CPU-bound Python; on threads they share one interpreter
lock and together use about one CPU core. For large evidence each runs in a worker process of its
own interpreter (:func:`worker_process_count`). A worker rebuilds the run's collection scope once
from the parent's options, collects the providers sent to it exactly as a thread would, reports
rows and messages while it does, and returns with each payload the run-wide records a provider
leaves behind (decoder executions, media scan builds and outcomes, file digests), which the parent
merges into its own.
"""

from __future__ import annotations

import multiprocessing
import multiprocessing.util
import os
import signal
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from multiprocessing.context import SpawnContext
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .. import collection_index, files, hash_cache
from ..collection_scope import current_scope
from .memory import available_memory_bytes, current_memory_rss_bytes

if TYPE_CHECKING:
    from .progress import RunProgress

ARTIFACT_PROCESSES_ENV = "RAPIDTRIAGE_ARTIFACT_PROCESSES"


# WHY: measured on the 98,000 files of a Windows 7 image: the peaks of eight workers were 314 to 818 MB and
# 3.9 GB together with the parent; the rest of the run and the analyst's other programs keep the reserve.
WORKER_MEMORY_BYTES = 512 * 1024 * 1024
MEMORY_RESERVE_BYTES = 2 * 1024 * 1024 * 1024


def worker_process_count(queued: int, limit: int, *, large_evidence: bool) -> int:
    """Worker processes for ``queued`` providers, at most ``limit``; 0 collects on threads.

    ``RAPIDTRIAGE_ARTIFACT_PROCESSES`` = ``1`` always uses processes, ``0`` never. Unset, processes are used for
    ``large_evidence`` when free memory allows two or more: starting them takes longer than reading a small folder.
    """
    setting = (os.environ.get(ARTIFACT_PROCESSES_ENV) or "").strip()
    # WHY: worker_context needs -P (Python 3.11); older versions collect the evidence on threads. A frozen
    # build has no interpreter to start.
    if setting == "0" or sys.version_info < (3, 11) or getattr(sys, "frozen", False) or not queued:
        return 0
    if setting == "1":
        return min(limit, queued)
    if not large_evidence:
        return 0
    affordable = (available_memory_bytes() - MEMORY_RESERVE_BYTES) // WORKER_MEMORY_BYTES
    workers = min(limit, queued, affordable)
    return workers if workers >= 2 else 0


_interpreter_flags = multiprocessing.util._args_from_interpreter_flags


def _worker_flags() -> list[str]:
    flags = _interpreter_flags()
    return flags if "-P" in flags or "-I" in flags else [*flags, "-P"]


def worker_context() -> SpawnContext:
    """The start method of worker processes; they import from the installation only, like their parent."""
    # WHY: a worker starts in the working folder, which may hold evidence; multiprocessing has no option for its flags.
    multiprocessing.util._args_from_interpreter_flags = _worker_flags
    return multiprocessing.get_context("spawn")


@dataclass(frozen=True)
class WorkerState:
    scope_root: str | None
    build_options: dict[str, object] = field(default_factory=dict)
    tool_output_dirs: dict[str, int] = field(default_factory=dict)
    run_output_dirs: dict[str, int] = field(default_factory=dict)
    image_sources: dict[str, tuple[list[str], int, int]] = field(default_factory=dict)


def worker_state() -> WorkerState:
    """What a worker process needs to see the evidence the way this process does."""
    scope = current_scope()
    tool_dirs, run_dirs = files.output_dir_registrations()
    return WorkerState(
        scope_root=str(scope.root) if scope is not None and scope.root is not None else None,
        build_options=dict(scope.build_options) if scope is not None else {},
        tool_output_dirs=tool_dirs,
        run_output_dirs=run_dirs,
        image_sources=collection_index.e01_image_sources(),
    )


_CANCEL_EVENTS: Mapping[str, Any] = {}
_REPORTS: Any = None
_SENT_DIGESTS: dict[tuple[str, int, int, int, int], dict[str, str]] = {}
REPORT_SECONDS = 1.0
STARTED = "started"


def cancel_events(kinds: Iterable[str], context: Any) -> dict[str, Any]:
    """One event per provider, made before the pool starts so its workers inherit them."""
    return {kind: context.Event() for kind in kinds}


def _end_with_parent() -> None:
    parent = multiprocessing.parent_process()
    if parent is not None:
        parent.join()
        os._exit(1)


def init_worker(state: WorkerState, cancel: Mapping[str, Any] | None = None, reports: Any = None) -> None:
    global _CANCEL_EVENTS, _REPORTS
    _CANCEL_EVENTS, _REPORTS = dict(cancel or {}), reports
    # WHY: Ctrl+C reaches every process of the console; the run cancels its workers through their events, so
    # that the evidence rows written so far are kept.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    # A run that is ended from outside must not leave workers that go on writing to its folder.
    threading.Thread(target=_end_with_parent, name="rapidtriage-parent-watch", daemon=True).start()
    files.restore_output_dir_registrations(state.tool_output_dirs, state.run_output_dirs)
    collection_index.restore_e01_image_sources(state.image_sources)
    if state.scope_root is not None:
        files.enable_evidence_path_cache(Path(state.scope_root), **state.build_options)  # type: ignore[arg-type]
    elif state.build_options.get("scratch_root") is not None:
        # WHY: a worker of a run without an index still keeps snapshot copies outside the evidence root.
        files.enable_evidence_path_cache(**state.build_options)  # type: ignore[arg-type]
    if reports is not None:
        reports.put(("", STARTED, os.getpid()))


def _take_scope_records() -> dict[str, Any]:
    scope = current_scope()
    if scope is None:
        return {}
    with scope.lock:
        records = {
            "decoder_executions": Counter(scope.decoder_executions),
            "media_scan_builds": dict(scope.media_scan_builds),
            "media_scan_outcomes": set(scope.media_scan_outcomes),
        }
        scope.decoder_executions.clear()
        scope.media_scan_builds.clear()
        scope.media_scan_outcomes.clear()
    return records


def collect_in_worker(
    input_root: Any,
    *,
    kind: str,
    rule_set: Any,
    records_path: Path | None,
    collector_options: Mapping[str, object] | None,
) -> tuple[tuple[dict[str, object], str, str, int], dict[str, Any]]:
    from .artifact_collection import timed_artifact_collection

    _take_scope_records()
    event = _CANCEL_EVENTS.get(kind)
    report = _Reporter(kind)
    outcome = timed_artifact_collection(
        input_root, kind=kind, rule_set=rule_set, records_path=records_path, collector_options=collector_options,
        # WHY: the run plan's cancel request lives in the parent; without it a cancelled provider ran to its end and its rows were stored as a complete artifact output.
        check_cancel=event.is_set if event is not None else None,
        on_rows=report.rows,
        on_message=report.message,
    )
    records = _take_scope_records()
    records["hash_cache"] = hash_cache.drain_hash_cache_records(_SENT_DIGESTS)
    records["worker_rss"] = {os.getpid(): current_memory_rss_bytes()}
    return outcome, records


class _Reporter:
    """Sends the row count and phase message of one provider to the parent, at most once a second each."""

    def __init__(self, kind: str) -> None:
        self._kind = kind
        self._next = {"rows": 0.0, "message": 0.0}

    def rows(self, rows: int) -> None:
        self._send("rows", rows)

    def message(self, message: str) -> None:
        self._send("message", message)

    def _send(self, field_name: str, value: object) -> None:
        now = time.monotonic()
        if _REPORTS is not None and now >= self._next[field_name]:
            self._next[field_name] = now + REPORT_SECONDS
            _REPORTS.put((self._kind, field_name, value))


def forward_reports(reports: Any, progress: RunProgress | None) -> bool:
    """Hand what the workers sent so far to the run's progress; whether one of them said that it started."""
    started = False
    while not reports.empty():
        kind, field_name, value = reports.get()
        if field_name == STARTED:
            started = True
        elif progress is not None:
            progress.task_progress(kind, **{field_name: value})
    return started


def merge_scope_records(records: Mapping[str, Any]) -> None:
    if "hash_cache" in records:
        hash_cache.absorb_hash_cache_records(records["hash_cache"])
    scope = current_scope()
    if scope is None or not records:
        return
    with scope.lock:
        scope.decoder_executions.update(records.get("decoder_executions") or {})
        scope.media_scan_builds.update(records.get("media_scan_builds") or {})
        scope.media_scan_outcomes.update(records.get("media_scan_outcomes") or ())
