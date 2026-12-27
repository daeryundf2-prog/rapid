"""The shared evidence-tree traversal helpers for collectors, without the files that already ended the collector once."""
from __future__ import annotations

import os
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from ..core import files
from ..core.unread_evidence import current_watch

__all__ = ["iter_evidence_files", "iter_evidence_paths", "sorted_evidence_files"]


def _passed_over() -> Mapping[str, object]:
    watch = current_watch()
    return watch.passed_over if watch is not None else {}


def _kept(paths: Iterable[Path]) -> Iterator[Path]:
    for path in paths:
        if os.path.normcase(os.path.abspath(path)) not in _passed_over():
            yield path


def iter_evidence_paths(root: Path, pattern: str = "*") -> Iterable[Path]:
    paths = files.iter_evidence_paths(root, pattern)
    return _kept(paths) if _passed_over() else paths


def iter_evidence_files(root: Path) -> Iterable[Path]:
    paths = files.iter_evidence_files(root)
    return _kept(paths) if _passed_over() else paths


def sorted_evidence_files(root: Path) -> list[Path]:
    paths = files.sorted_evidence_files(root)
    return list(_kept(paths)) if _passed_over() else paths
