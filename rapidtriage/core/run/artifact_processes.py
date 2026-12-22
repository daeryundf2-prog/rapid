"""Artifact providers in worker processes (``RAPIDTRIAGE_ARTIFACT_PROCESSES=1``).

The providers of the artifacts stage are CPU-bound Python; on threads they share one interpreter
lock. With this option each runs in a worker process of its own interpreter. A worker rebuilds the
run's collection scope (and its evidence index) once from the parent's options, collects the
providers sent to it exactly as a thread would, and returns with each payload the run-wide
records a provider leaves on its scope (decoder executions, media scan builds and outcomes), which
the parent merges into its own scope.
"""

from __future__ import annotations

import multiprocessing
import multiprocessing.util
import os
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from multiprocessing.context import SpawnContext
from pathlib import Path
from typing import Any

from .. import collection_index, files
from ..collection_scope import current_scope

ARTIFACT_PROCESSES_ENV = "RAPIDTRIAGE_ARTIFACT_PROCESSES"


def artifact_processes_enabled() -> bool:
    # WHY: worker_context needs -P (Python 3.11); older versions collect the evidence on threads.
    return (os.environ.get(ARTIFACT_PROCESSES_ENV) or "").strip() == "1" and sys.version_info >= (3, 11)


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


def cancel_events(kinds: Iterable[str], context: Any) -> dict[str, Any]:
    """One event per provider, made before the pool starts so its workers inherit them."""
    return {kind: context.Event() for kind in kinds}


def init_worker(state: WorkerState, cancel: Mapping[str, Any] | None = None) -> None:
    global _CANCEL_EVENTS
    _CANCEL_EVENTS = dict(cancel or {})
    files.restore_output_dir_registrations(state.tool_output_dirs, state.run_output_dirs)
    collection_index.restore_e01_image_sources(state.image_sources)
    if state.scope_root is not None:
        files.enable_evidence_path_cache(Path(state.scope_root), **state.build_options)  # type: ignore[arg-type]
    elif state.build_options.get("scratch_root") is not None:
        # WHY: a worker of a run without an index still keeps snapshot copies outside the evidence root.
        files.enable_evidence_path_cache(**state.build_options)  # type: ignore[arg-type]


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
    outcome = timed_artifact_collection(
        input_root, kind=kind, rule_set=rule_set, records_path=records_path, collector_options=collector_options,
        # WHY: the run plan's cancel request lives in the parent; without it a cancelled provider ran to its end and its rows were stored as a complete artifact output.
        check_cancel=event.is_set if event is not None else None,
    )
    return outcome, _take_scope_records()


def merge_scope_records(records: Mapping[str, Any]) -> None:
    scope = current_scope()
    if scope is None or not records:
        return
    with scope.lock:
        scope.decoder_executions.update(records.get("decoder_executions") or {})
        scope.media_scan_builds.update(records.get("media_scan_builds") or {})
        scope.media_scan_outcomes.update(records.get("media_scan_outcomes") or ())
