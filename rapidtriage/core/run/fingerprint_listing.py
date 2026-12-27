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
from ..provider_progress import raise_if_stage_cancelled

# WHY: Fingerprints need the path and logical byte size, the exact nanosecond
# timestamp for identity, and its stat-compatible seconds value for the summary.
FileMetadata = tuple[Path, int, int, float]
DirectoryReader = Callable[[Path], list[tuple[str, bool, bool, int, int]]]
# WHY: ``unreadable_directories`` has the relative path ("" for the root) of every evidence folder the listing could not read.
Listing = dict[str, object]


def _walk_paths(root: Path, stats: WalkStats, selection: Listing) -> Iterator[Path]:
    try:
        if root.is_dir():
            yield from iter_evidence_files(root, stats)
        else:
            yield root
    finally:
        _record_unreadable(root, stats, selection)


def _record_unreadable(root: Path, stats: WalkStats, selection: Listing) -> None:
    # WHY: an evidence folder that could not be listed hides its files; a later --resume must not call them removed.
    selection["unreadable_dirs"] = stats.unreadable_dirs
    selection["unreadable_directories"] = sorted(
        "" if (relative := path.relative_to(root).as_posix()) == "." else relative for path in stats.unreadable_paths
    )


def _directory_metadata(
    root: Path, read_directory: DirectoryReader, stats: WalkStats | None = None
) -> Iterator[Path | FileMetadata]:
    # WHY: A file cap must select the same evidence as iter_evidence_files: sort
    # entries, yield files first, then pop directories from the stack.
    # WHY: Yield in-root file aliases as paths so both evidence walks record
    # the same target metadata and alias destination.
    stats = stats if stats is not None else WalkStats()
    keep_file_link = evidence_file_link_filter(root)
    pending = [root]
    while pending:
        raise_if_stage_cancelled()
        directory = pending.pop()
        try:
            entries = read_directory(directory)
        except (PermissionError, FileNotFoundError):
            if directory == root:
                raise
            stats.unreadable_dirs += 1
            stats.unreadable_paths.append(directory)
            continue
        for name, is_dir, reparse, size, mtime_ns in sorted(entries):
            path = directory / name
            if is_dir:
                if not reparse and not _relative_has_tool_output_dir(root, path.relative_to(root).parts):
                    pending.append(path)
                continue
            if reparse:
                # WHY: A reparse file can carry evidence bytes without being a link.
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


def _buffered_then_lazy(
    buffered: list[Path | FileMetadata],
    rows: Iterator[Path | FileMetadata],
    stats: WalkStats,
    selection: Listing,
    root: Path,
) -> Iterator[Path | FileMetadata]:
    # WHY: The fingerprint drops an in-root alias row whose target stat fails and then asks for
    # one more native row, so the truncation marker for evidence beyond the cap survives
    # without enumerating rows the cap never reaches.
    yield from buffered
    try:
        for row in rows:
            selection["unreadable_dirs"] = stats.unreadable_dirs
            yield row
    except OSError as exc:
        # WHY: Rows were already published, so the evidence scan cannot restart on the walk;
        # the listing records the native error that leaves this fingerprint truncated.
        selection["reason"] = f"directory enumeration failed ({exc})"
        raise
    finally:
        _record_unreadable(root, stats, selection)


def fingerprint_metadata(
    root: Path, live: bool, max_files: int
) -> tuple[Iterable[Path | FileMetadata], Listing]:
    """Restart a failed native enumeration from the root before publishing any rows.

    Rows past the first ``max_files + 1`` are listed only on demand; a native error there
    is recorded as the listing reason and reaches the caller, which records the scan as truncated.
    """
    selection: Listing = {"backend": "walk", "reason": "default", "requested": "live" if live else "walk"}
    walk = _walk_paths(root, WalkStats(), selection)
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
        # WHY: One extra evidence row distinguishes a scan at the limit from a
        # truncated scan; buffering lets a failed native scan restart without mixing backends.
        if max_files > 0:
            result: Iterable[Path | FileMetadata] = _buffered_then_lazy(
                list(islice(rows, max_files + 1)), rows, stats, selection, root
            )
        else:
            result = list(rows)
    except OSError as exc:
        selection["reason"] = f"directory enumeration failed ({exc})"
        return walk, selection
    selection.update(backend="FindFirstFileExW", reason="requested metadata-only directory listing")
    _record_unreadable(root, stats, selection)
    return result, selection
