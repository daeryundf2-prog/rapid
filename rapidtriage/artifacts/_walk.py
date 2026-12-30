"""The shared evidence-tree traversal helpers for collectors, without the files that already ended the collector once."""
from __future__ import annotations

import os
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path

from ..core import files
from ..core.files.packed_paths import PackedPaths
from ..core.unread_evidence import current_watch

__all__ = ["iter_evidence_files", "iter_evidence_paths", "sorted_evidence_files", "sorted_evidence_paths"]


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


def sorted_evidence_files(root: Path) -> Sequence[Path]:
    return _without_passed_over(files.sorted_evidence_files(root))


def sorted_evidence_paths(root: Path) -> Sequence[Path]:
    """Every file and folder in the order of ``sorted_evidence_files``. WHY: evidence: a list that a collector sorts for itself
    takes gigabytes on a large PC, and this one is shared by all of them."""
    return _without_passed_over(files.sorted_evidence_paths(root))


def _without_passed_over(paths: Sequence[Path]) -> Sequence[Path]:
    if not (left_out := _passed_over()):
        return paths
    if isinstance(paths, PackedPaths):
        return paths.kept(lambda path: os.path.normcase(os.path.abspath(path)) not in left_out)
    return list(_kept(paths))
