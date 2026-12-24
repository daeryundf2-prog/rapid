"""Re-export of the shared evidence-tree traversal helpers for collectors."""
from __future__ import annotations

from pathlib import Path

from ..core.files import iter_evidence_files, iter_evidence_paths, sorted_evidence_files

__all__ = ["evidence_relative_path", "iter_evidence_files", "iter_evidence_paths", "sorted_evidence_files"]


def evidence_relative_path(path: Path, root: Path) -> Path:
    """``path`` from the evidence root's own folder name on.

    A folder above the root belongs to the examiner's machine; its name says nothing about the evidence.
    """
    try:
        return Path(root.name) / path.relative_to(root)
    except ValueError:
        return path
