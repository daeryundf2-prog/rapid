"""Path and content caches owned by the calling run and its provider workers."""

from __future__ import annotations

import threading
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


# Some library callers nest enable/disable. A rootless scope masks an outer
# indexed one; releasing it restores the caller's previous view.
scopes: ContextVar[tuple[CollectionScope, ...]] = ContextVar("collection_scopes", default=())


def current_scope() -> CollectionScope | None:
    stack = scopes.get()
    return stack[-1] if stack and stack[-1].active else None
