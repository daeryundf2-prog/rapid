"""Source enumeration, identity stamps, and guarded reads."""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import unicodedata
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

from ..link_safe_walk import RootLinkGuard
from .signatures import CarvingSourceChanged

# Source files are scanned in bounded windows so multi-GB inputs do not
# load into memory. The overlap carries incomplete headers across chunk
# boundaries; candidates found in the overlap are emitted once by the
# deferral rule in _scan_source.
SCAN_CHUNK_BYTES = 8 * 1024 * 1024


@contextmanager
def _open_source(path: Path, stamp: _SourceStamp | None):
    with path.open("rb") as handle:
        if stamp is not None and _source_stamp(os.fstat(handle.fileno()), path) != stamp:
            raise CarvingSourceChanged(f"input source changed before scan: {path}")
        yield handle
        if stamp is not None and (
            _source_stamp(os.fstat(handle.fileno()), path) != stamp or _source_stamp(path.stat(), path) != stamp
        ):
            raise CarvingSourceChanged(f"input source changed during scan: {path}")


def _hash_window(handle, remaining: int, *, copy_to=None) -> str:
    digest = hashlib.sha256()
    while remaining:
        chunk = handle.read(min(SCAN_CHUNK_BYTES, remaining))
        if not chunk:
            raise OSError("short read in carving input window")
        digest.update(chunk)
        if copy_to is not None and copy_to.write(chunk) != len(chunk):
            raise OSError("short write in carving verification spool")
        remaining -= len(chunk)
    return digest.hexdigest()


def _iter_carving_entries(
    root: Path, *, on_error: Callable[[OSError], None] | None,
    visited: set[Path] | None, exclude_dir: Path | None, include_directory_links: bool = False,
    enter: Callable[[Path], bool] | None = None,
) -> Iterable[tuple[Path, os.DirEntry | None]]:
    if root.is_file():
        yield root, None
        return
    directories = [root]
    while directories:
        parent = directories.pop()
        if os.path.islink(parent):
            continue
        try:
            with os.scandir(parent) as listing:
                entries = list(listing)
        except OSError as exc:
            if on_error:
                on_error(exc)
            continue
        if visited is not None:
            visited.add(parent)
        children = []
        for entry in entries:
            path = parent / entry.name
            try:
                is_dir = entry.is_dir(follow_symlinks=not include_directory_links)
            except OSError:
                is_dir = False
            if is_dir:
                if path != exclude_dir and (enter is None or enter(path)):
                    children.append(path)
            else:
                yield path, entry
        directories.extend(reversed(children))


def _entry_identity(path: Path, entry: os.DirEntry | None = None) -> dict[str, int] | None:
    try:
        if entry is None:
            info = path.lstat()
            device, inode = info.st_dev, info.st_ino
        else:
            device, inode = path.parent.stat().st_dev, entry.inode()
    except OSError:
        return None
    return {"device": device, "inode": inode} if inode else None


def _directory_identity(path: Path) -> dict[str, int] | None:
    try:
        info = path.lstat()
    except OSError:
        return None
    if not stat.S_ISDIR(info.st_mode) or not info.st_ino:
        return None
    return {"device": info.st_dev, "inode": info.st_ino}


def _source_key(path: Path, source_root: Path) -> str:
    try:
        return str(path.relative_to(source_root))
    except ValueError:
        return str(path)


def _directory_entry_path(path: Path, *, allow_unlisted_parent: bool = False) -> Path:
    """Recover the stored spelling when the filesystem accepts a case alias."""
    folded = unicodedata.normalize("NFC", path.name).casefold()
    candidates = []
    try:
        siblings = os.scandir(path.parent)
    except PermissionError:
        if allow_unlisted_parent:
            return path
        raise
    with siblings:
        for sibling in siblings:
            if sibling.name == path.name:
                return path
            if unicodedata.normalize("NFC", sibling.name).casefold() == folded:
                candidates.append(Path(sibling.path))
    # WHY: Two case-sensitive hard links can share an inode, so only the exact name preserves path provenance.
    identity = path.lstat()
    return next((p for p in candidates if os.path.samestat(p.lstat(), identity)), path)


def _nested_output_path(root: Path, output: Path) -> Path:
    """Use the spelling source enumeration will see for a nested destination."""
    if root.is_dir():
        for parent in (output, *output.parents):
            if parent == root or (parent.is_dir() and parent.samefile(root)):
                nested = root
                for name in output.relative_to(parent).parts:
                    nested = nested / name
                    if nested.exists():
                        nested = _directory_entry_path(nested)
                return nested
    return output


class _LinkStamp(TypedDict, total=False):
    link_target: str


class _SourceStamp(_LinkStamp):
    size: int
    mtime_ns: int
    device: int
    inode: int


def _source_stamp(info: os.stat_result, path: Path) -> _SourceStamp:
    stamp: _SourceStamp = {
        "size": info.st_size, "mtime_ns": info.st_mtime_ns, "device": info.st_dev, "inode": info.st_ino,
    }
    if path.is_symlink():
        stamp["link_target"] = os.readlink(path)
    return stamp


def _link_target(path: Path) -> str:
    """Where the link ``path`` leads; empty when Windows gives no target for this kind of link."""
    try:
        return os.readlink(path)
    except (OSError, ValueError):
        return ""


@dataclass
class SourceInventory:
    """What one walk of the source tree found; keys are paths relative to the source root."""

    paths: list[Path] = field(default_factory=list)
    stamps: dict[str, _SourceStamp | None] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    pending_entry_ids: dict[str, dict[str, int] | None] = field(default_factory=dict)
    non_sources: set[str] = field(default_factory=set)
    outside_links: dict[str, str] = field(default_factory=dict)
    outside_folders: set[str] = field(default_factory=set)
    visited_directories: set[Path] = field(default_factory=set)
    directory_errors: dict[str, dict[str, object]] = field(default_factory=dict)


def enumerate_sources(
    source_root: Path, *, extensions: set[str], generated: set[Path], extract_dir: Path | None
) -> SourceInventory:
    """List and stamp the source files, leaving out ``generated`` files and everything in ``extract_dir``.

    A link that leads out of ``source_root`` is not a source; ``outside_links`` keeps its target. A folder link or
    junction that leads out is not entered; ``outside_folders`` names it."""
    inventory = SourceInventory()
    guard = RootLinkGuard(source_root)

    def enter(folder: Path) -> bool:
        if guard.allows(folder):
            return True
        inventory.outside_folders.add(_source_key(folder, source_root))
        return False

    def enumeration_failed(exc: OSError) -> None:
        path = Path(exc.filename)
        inventory.visited_directories.add(path)
        inventory.directory_errors[str(path)] = {
            "reason": f"enumeration-error:{exc}",
            "identity": _directory_identity(path),
            "allow_discovery": True,
        }

    for path, entry in _iter_carving_entries(
        source_root, on_error=enumeration_failed, visited=inventory.visited_directories,
        exclude_dir=extract_dir, include_directory_links=True, enter=enter,
    ):
        if path in generated or (extract_dir is not None and path.is_relative_to(extract_dir)):
            continue
        if extensions and path.suffix.lower() not in extensions:
            continue
        key = _source_key(path, source_root)
        if not guard.allows(path):
            # WHY: evidence provenance: the bytes behind this link belong to the analysis PC, not to the evidence.
            inventory.outside_links[key] = _link_target(path)
            continue
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                inventory.non_sources.add(key)
                continue
            inventory.stamps[key] = _source_stamp(info, path)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP) and path.is_symlink():
                inventory.non_sources.add(key)
                continue
            inventory.pending_entry_ids[key] = _entry_identity(path, entry)
            inventory.stamps[key] = None
            inventory.errors[key] = f"stat-error:{exc}"
        inventory.paths.append(path)
    inventory.paths.sort(key=lambda p: str(p).lower())
    return inventory
