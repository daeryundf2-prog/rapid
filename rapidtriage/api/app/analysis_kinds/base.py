"""Shared base of the analysis kinds: options model and evidence walk."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from ....core.files import RUN_OUTPUT_DIR_PREFIX
from ....core.link_safe_walk import WalkStats, iter_files_no_links
from ..analyses import AnalysisContext

GIB = 1024 * 1024 * 1024
# Directory walks check for cancellation every this many walked entries.
CANCEL_CHECK_EVERY = 500


def run_output_pruner(output_dir: Path) -> Callable[[Path], bool]:
    """``prune_dir`` for evidence walks: this run's output dir and any ``rapidtriage-run*`` folder.

    Same rule as ``core.files.iter_evidence_paths`` (the tool's own outputs are
    never re-read as evidence), applied per directory so pruned subtrees are
    never listed (each prune is counted in ``WalkStats.pruned_dirs``). A
    ``mobile-inner`` folder is pruned only when it is this run's own copy folder
    (``<output_dir>/mobile-inner``) or another registered run copy folder -- a
    marker file planted in the evidence never hides it (R6 S2 review).
    """
    from ....core.files import MOBILE_INNER_DIR_NAME, is_tool_output_dir

    own = os.path.normcase(os.path.abspath(output_dir))
    own_inner = (output_dir / MOBILE_INNER_DIR_NAME,)

    def prune(path: Path) -> bool:
        return (
            path.name.startswith(RUN_OUTPUT_DIR_PREFIX)
            or is_tool_output_dir(path, own_dirs=own_inner)
            or os.path.normcase(os.path.abspath(path)) == own
        )

    return prune


def iter_evidence_files(
    ctx: AnalysisContext, root: Path, stats: WalkStats
) -> Iterator[Path]:
    """Files under ``root`` for a kind runner: links never followed, run outputs pruned, cancellable."""
    if root.is_file():
        yield root
        return
    yield from iter_files_no_links(
        root,
        check_cancel=ctx.check_cancel,
        every=CANCEL_CHECK_EVERY,
        prune_dir=run_output_pruner(ctx.scope.output_dir.resolve()),
        stats=stats,
    )


def unreadable_summary(stats: WalkStats) -> dict[str, object]:
    """Folders and files the walk could not open: they were not examined, so the summary names them."""
    return {"unreadable_path_count": len(stats.unreadable_paths), "unreadable_paths": stats.unreadable_paths[:200]}


class _Options(BaseModel):
    model_config = ConfigDict(extra="forbid")
