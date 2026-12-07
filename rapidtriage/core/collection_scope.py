"""Path and content caches owned by the calling run and its provider workers."""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .collection_index import CollectionIndex
    from .files import _EvidencePathSnapshot


DecoderCounts = Counter[tuple[str, str, str, str]]
# WHY: one collection's counter follows its worker into the streaming provider thread, so the
# provenance stored with that output is its own.
provider_decoders: ContextVar[DecoderCounts | None] = ContextVar("provider_decoders", default=None)


@contextmanager
def capture_provider_decoders() -> Iterator[DecoderCounts]:
    counts = DecoderCounts()
    token = provider_decoders.set(counts)
    try:
        yield counts
    finally:
        provider_decoders.reset(token)


# WHY: a pass the Rust engine abandoned is redone from the start on Python; the abandoned
# attempt produced no rows, so its executions must not reach the run's decoder provenance.
held_decoders: ContextVar[DecoderCounts | None] = ContextVar("held_decoders", default=None)


@contextmanager
def held_decoder_executions() -> Iterator[None]:
    """Record the block's decoder executions when it completes; a block that raises records none.
    A completed block nested in another hands its executions to the outer one."""
    outer = held_decoders.get()
    held = DecoderCounts()
    token = held_decoders.set(held)
    try:
        yield
    finally:
        held_decoders.reset(token)
    if outer is not None:
        outer.update(held)
        return
    for event, count in held.items():
        _count_decoder_execution(event, count)


@dataclass(eq=False)
class CollectionScope:
    root: Path | None
    legacy: bool
    snapshots: dict[str, _EvidencePathSnapshot] = field(default_factory=dict)
    sorted_files: dict[str, list[Path]] = field(default_factory=dict)
    stats: dict[tuple[str, bool], object] = field(default_factory=dict)
    resolves: dict[tuple[str, bool], str] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    index: CollectionIndex | None = None
    # WHY: Private copies of evidence go where the run chose at enable time, outside the evidence root
    # and honouring its scratch parent (the output drive), else into a private directory in the run's
    # output folder (``scratch_owned``: removed when the run releases its scope); None when neither exists.
    scratch: Path | None = None
    scratch_owned: bool = False
    active: bool = True
    # WHY: The run receipt collects outcomes from scheduler and provider threads, including non-indexed runs.
    media_scan_builds: dict[str, dict[str, object]] = field(default_factory=dict)
    media_scan_outcomes: set[tuple[str, str]] = field(default_factory=set)
    decoder_executions: DecoderCounts = field(default_factory=Counter)


# Some library callers nest enable/disable. A rootless scope masks an outer
# indexed one; releasing it restores the caller's previous view.
scopes: ContextVar[tuple[CollectionScope, ...]] = ContextVar("collection_scopes", default=())

# WHY: a collection outside a rooted scope (library ``run_artifact_collection``, the CLI, a timeline)
# still knows its evidence root: (root, directory chosen outside it or None), set by
# ``collection_index.scratch_outside``, keeps its private evidence copies off that root.
evidence_scratch: ContextVar[tuple[Path, Path | None] | None] = ContextVar("evidence_scratch", default=None)


def current_scope() -> CollectionScope | None:
    stack = scopes.get()
    return stack[-1] if stack and stack[-1].active else None


def record_decoder_execution(role: str, engine: str, fallback_reason: str = "", *, operation: str = "") -> None:
    """Track the decoder used by a provider in this run, including runtime retries."""
    event = (role, operation, engine, fallback_reason)
    held = held_decoders.get()
    if held is not None:
        held[event] += 1
    else:
        _count_decoder_execution(event, 1)


def _count_decoder_execution(event: tuple[str, str, str, str], count: int) -> None:
    scope = current_scope()
    if scope is not None:
        with scope.lock:
            scope.decoder_executions[event] += count
            provider = provider_decoders.get()
            if provider is not None:
                provider[event] += count


def decoder_audit_fields(provider: DecoderCounts | None = None) -> dict[str, dict[str, object]]:
    scope = current_scope()
    if scope is None:
        return {}
    with scope.lock:
        counts = (scope.decoder_executions if provider is None else provider).copy()
    totals: dict[str, Counter[tuple[str, str]]] = {}
    operations: dict[str, dict[str, Counter[tuple[str, str]]]] = {}
    for (role, operation, engine, reason), count in counts.items():
        totals.setdefault(role, Counter())[engine, reason] += count
        if operation:
            operations.setdefault(role, {}).setdefault(operation, Counter())[engine, reason] += count

    fields = {role: _execution_fields(total) for role, total in totals.items()}
    for role, details in operations.items():
        fields[role]["operations"] = {name: _execution_fields(detail) for name, detail in sorted(details.items())}
    return fields


def _execution_fields(counts: Counter[tuple[str, str]]) -> dict[str, object]:
    engines = {engine for engine, _ in counts}
    fallbacks: Counter[str] = Counter()
    for (_, reason), count in counts.items():
        if reason:
            fallbacks[reason] += count
    return {
        "executed": next(iter(engines)) if len(engines) == 1 else "mixed",
        "executed_fallback_count": sum(fallbacks.values()),
        "executed_fallback_reason": ", ".join(sorted(fallbacks)),
        "executed_fallback_reasons": dict(sorted(fallbacks.items())),
    }
