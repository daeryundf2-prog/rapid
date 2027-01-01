"""Path and content caches owned by the calling run and its provider workers."""

from __future__ import annotations

import threading
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar, cast

if TYPE_CHECKING:
    from .collection_index import CollectionIndex
    from .files import _EvidencePathSnapshot


Shared = TypeVar("Shared")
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
    sorted_files: dict[tuple[str, str], Sequence[Path]] = field(default_factory=dict)
    """The sorted listings of the evidence, by what they list and the root."""
    stats: dict[tuple[str, bool], object] = field(default_factory=dict)
    resolves: dict[tuple[str, bool], str] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    walks: defaultdict[tuple[str, str], threading.Lock] = field(default_factory=lambda: defaultdict(threading.Lock))
    """Held while one thread lists a root (``(kind of listing, root key)``): the others wait for its list."""
    shared: dict[tuple[str, str], object] = field(default_factory=dict)
    """Answers of :func:`run_shared`, by name and root."""
    unopened_folders: dict[str, str] = field(default_factory=dict)
    """Folders below the evidence root that a walk could not list, with the reason."""
    index: CollectionIndex | None = None
    active: bool = True
    # WHY: The run receipt collects outcomes from scheduler and provider threads, including non-indexed runs.
    media_scan_builds: dict[str, dict[str, object]] = field(default_factory=dict)
    media_scan_outcomes: set[tuple[str, str]] = field(default_factory=set)
    decoder_executions: DecoderCounts = field(default_factory=Counter)
    # WHY: a collection worker process rebuilds the same scope (and its evidence index) from these.
    build_options: dict[str, object] = field(default_factory=dict)


# Some library callers nest enable/disable. A rootless scope masks an outer
# indexed one; releasing it restores the caller's previous view.
scopes: ContextVar[tuple[CollectionScope, ...]] = ContextVar("collection_scopes", default=())


# WHY: a collection outside a run scope (CLI ``artifacts``, a timeline, the evidence viewer) still knows its
# evidence root; ``(root, private scratch or None)`` keeps its private evidence copies off that root.
evidence_scratch: ContextVar[tuple[Path, Path | None] | None] = ContextVar("evidence_scratch", default=None)


IMAGE_COPY_INPUT_KINDS = frozenset({"e01-derived", "disk-image-derived", "archive-image-derived"})
evidence_kind: ContextVar[str] = ContextVar("evidence_kind", default="")
"""The input kind of the evidence the collectors read; empty outside :func:`evidence_of`."""


@contextmanager
def evidence_of(input_kind: str) -> Iterator[None]:
    """Collect from an input root of ``input_kind`` (:data:`evidence_kind`)."""
    token = evidence_kind.set(input_kind)
    try:
        yield
    finally:
        evidence_kind.reset(token)


def current_scope() -> CollectionScope | None:
    stack = scopes.get()
    return stack[-1] if stack and stack[-1].active else None


def run_shared(name: str, root: Path, build: Callable[[], Shared]) -> Shared:
    """``build()`` once per run and evidence root for several collectors, on every call outside a run.

    The collectors that ask while one of them builds wait for its answer; none may change it.
    """
    scope = current_scope()
    if scope is None:
        return build()
    key = name, str(root)
    with scope.lock:
        building = scope.walks[key]
    with building:
        answer = cast("Shared | None", scope.shared.get(key))
        if answer is None:
            answer = build()
            if scope.active:
                scope.shared[key] = answer
        return answer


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
