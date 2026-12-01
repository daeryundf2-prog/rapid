"""File metadata in the traversal order used by the bounded run fingerprint."""

from __future__ import annotations

import stat
import sys
from collections.abc import Callable, Iterable, Iterator
from itertools import islice
from pathlib import Path

from ..e01_extract_engine import load_extract_extension
from ..files import (
    _relative_has_tool_output_dir,
    evidence_file_link_filter,
    iter_evidence_files,
)
from ..link_safe_walk import WalkStats, info_is_link

# Path, logical size, integer nanoseconds and the stat-compatible seconds summary.
FileMetadata = tuple[Path, int, int, float]
DirectoryReader = Callable[[Path], list[tuple[str, bool, bool, int, int]]]


def _walk_paths(root: Path) -> Iterator[Path]:
    if root.is_dir():
        yield from iter_evidence_files(root)
    else:
        yield root


def _directory_metadata(
    root: Path, read_directory: DirectoryReader, stats: WalkStats | None = None
) -> Iterator[Path | FileMetadata]:
    # Match iter_evidence_files: sorted entries, files first, then directories
    # popped from a stack. Bounded scans depend on this order. An in-root file
    # alias the walk keeps (evidence_file_link_filter) is yielded as its Path,
    # so the fingerprint records it exactly as on the walk: the target's
    # metadata and where it points.
    stats = stats if stats is not None else WalkStats()
    keep_file_link = evidence_file_link_filter(root)
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            entries = read_directory(directory)
        except (PermissionError, FileNotFoundError):
            if directory == root:
                raise
            stats.unreadable_dirs += 1
            continue
        for name, is_dir, reparse, size, mtime_ns in sorted(entries):
            path = directory / name
            if is_dir:
                if not reparse and not _relative_has_tool_output_dir(root, path.relative_to(root).parts):
                    pending.append(path)
                continue
            if reparse:
                # Keep data-bearing reparse files, as the ordinary walk does.
                info = path.lstat()
                if info_is_link(info):
                    if keep_file_link(path):
                        yield path
                    else:
                        stats.skipped_links += 1
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
            seconds, nanos = divmod(mtime_ns, 1_000_000_000)
            yield path, size, mtime_ns, seconds + nanos / 1_000_000_000


def fingerprint_metadata(
    root: Path, live: bool, max_files: int
) -> tuple[Iterable[Path | FileMetadata], dict[str, str | int]]:
    """Restart a failed native enumeration from the root before publishing any rows."""
    selection: dict[str, str | int] = {"backend": "walk", "reason": "default", "requested": "live" if live else "walk"}
    walk = _walk_paths(root)
    if not live:
        return walk, selection
    if sys.platform != "win32":
        selection["reason"] = "Windows directory enumeration unavailable on this platform"
        return walk, selection
    try:
        if not root.is_dir():
            selection["reason"] = "input is not a directory"
            return walk, selection
        engine, problem = load_extract_extension()
        reader = getattr(engine, "list_windows_directory", None)
        if reader is None:
            selection["reason"] = problem or "Windows directory enumeration unavailable in this build"
            return walk, selection
        stats = WalkStats()
        rows = _directory_metadata(root, reader, stats)
        # Keep one lookahead for the existing truncation check. Buffering
        # the bounded result allows an all-or-nothing backend fallback.
        result = list(islice(rows, max_files + 1)) if max_files > 0 else list(rows)
    except OSError as exc:
        selection["reason"] = f"directory enumeration failed ({exc})"
        return walk, selection
    selection.update(
        backend="FindFirstFileExW", reason="requested metadata-only directory listing", unreadable_dirs=stats.unreadable_dirs
    )
    return result, selection
