"""File metadata in the traversal order used by the bounded run fingerprint."""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable, Iterator
from itertools import islice
from pathlib import Path

from ..e01_extract_engine import load_extract_extension
from ..files import _relative_has_tool_output_dir, iter_evidence_paths
from ..link_safe_walk import RootLinkGuard

# Path, logical size, integer nanoseconds and the stat-compatible seconds summary.
FileMetadata = tuple[Path, int, int, float]
DirectoryReader = Callable[[Path], list[tuple[str, bool, bool, int, int]]]


def _walk_metadata(root: Path) -> Iterator[FileMetadata]:
    paths = iter_evidence_paths(root, "*") if root.is_dir() else (root,)
    for path in paths:
        yield from _walk_metadata_file(path)


def _directory_metadata(root: Path, read_directory: DirectoryReader) -> Iterator[FileMetadata]:
    guard = RootLinkGuard(root)
    # Let the installed pathlib select directories in its own rglob("*") order.
    # That order affects both the digest and the subset selected at max_files.
    for directory in root.glob("**/"):
        if _relative_has_tool_output_dir(root, directory.relative_to(root).parts) or not guard.allows(directory):
            continue
        try:
            entries = read_directory(directory)
        except (PermissionError, FileNotFoundError):
            continue  # pathlib's wildcard selector also omits unreadable or vanished directories.
        for name, is_dir, reparse, size, mtime_ns in entries:
            if is_dir:
                continue
            path = directory / name
            if reparse:
                # Enumeration describes the link. The ordinary walk follows an
                # in-root file link and rejects a link to an external target.
                if guard.allows(path):
                    yield from _walk_metadata_file(path)
                continue
            seconds, nanos = divmod(mtime_ns, 1_000_000_000)
            yield path, size, mtime_ns, seconds + nanos / 1_000_000_000


def _walk_metadata_file(path: Path) -> Iterator[FileMetadata]:
    if path.is_file():
        try:
            stat = path.stat()
        except OSError:
            return
        yield path, stat.st_size, stat.st_mtime_ns, stat.st_mtime


def fingerprint_metadata(
    root: Path, live: bool, max_files: int
) -> tuple[Iterable[FileMetadata], dict[str, str]]:
    """Restart a failed native enumeration from the root before publishing any rows."""
    selection = {"backend": "walk", "reason": "default", "requested": "live" if live else "walk"}
    if not live:
        return _walk_metadata(root), selection
    if sys.platform != "win32":
        selection["reason"] = "Windows directory enumeration unavailable on this platform"
    elif not root.is_dir():
        selection["reason"] = "input is not a directory"
    else:
        engine, problem = load_extract_extension()
        reader = getattr(engine, "list_windows_directory", None)
        if reader is None:
            selection["reason"] = problem or "Windows directory enumeration unavailable in this build"
        else:
            try:
                rows = _directory_metadata(root, reader)
                # Keep one lookahead for the existing truncation check. Buffering
                # the bounded result allows an all-or-nothing backend fallback.
                result = list(islice(rows, max_files + 1)) if max_files > 0 else list(rows)
            except OSError as exc:
                selection["reason"] = f"directory enumeration failed ({exc})"
            else:
                selection.update(backend="FindFirstFileExW", reason="requested metadata-only directory listing")
                return result, selection
    return _walk_metadata(root), selection
