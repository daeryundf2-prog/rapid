"""Path and content caches owned by the calling run and its provider workers."""

from __future__ import annotations

import threading
from collections import Counter
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .collection_index import CollectionIndex
    from .files import _EvidencePathSnapshot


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
    active: bool = True
    # WHY: The run receipt collects outcomes from scheduler and provider threads, including non-indexed runs.
    media_scan_builds: dict[str, dict[str, object]] = field(default_factory=dict)
    media_scan_outcomes: set[tuple[str, str]] = field(default_factory=set)
    decoder_executions: Counter[tuple[str, str, str]] = field(default_factory=Counter)


# Some library callers nest enable/disable. A rootless scope masks an outer
# indexed one; releasing it restores the caller's previous view.
scopes: ContextVar[tuple[CollectionScope, ...]] = ContextVar("collection_scopes", default=())


def current_scope() -> CollectionScope | None:
    stack = scopes.get()
    return stack[-1] if stack and stack[-1].active else None


def record_decoder_execution(role: str, engine: str, fallback_reason: str = "") -> None:
    """Track the decoder used by a provider in this run, including runtime retries."""
    scope = current_scope()
    if scope is not None:
        with scope.lock:
            scope.decoder_executions[role, engine, fallback_reason] += 1


def decoder_audit_fields() -> dict[str, dict[str, object]]:
    scope = current_scope()
    if scope is None:
        return {}
    with scope.lock:
        counts = scope.decoder_executions.copy()
    engines: dict[str, set[str]] = {}
    reasons: dict[str, Counter[str]] = {}
    for (role, engine, reason), count in counts.items():
        engines.setdefault(role, set()).add(engine)
        if reason:
            reasons.setdefault(role, Counter())[reason] += count
    fields = {}
    for role, used in engines.items():
        fallbacks = reasons.get(role, Counter())
        fields[role] = {
            "executed": next(iter(used)) if len(used) == 1 else "mixed",
            "executed_fallback_count": sum(fallbacks.values()),
            "executed_fallback_reason": ", ".join(sorted(fallbacks)),
            "executed_fallback_reasons": dict(sorted(fallbacks.items())),
        }
    return fields
