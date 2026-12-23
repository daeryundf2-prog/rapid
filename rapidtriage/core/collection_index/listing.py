"""Directory listings and the entries the index keeps of them."""

from __future__ import annotations

import errno
import os
import stat
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from ..link_safe_walk import REPARSE_TAG_NAME_SURROGATE, info_is_link

# WHY: FILETIME ticks (100 ns units since 1601-01-01) are the catalog row's modified/accessed
# timestamp encoding; engines/rust/crates/rapid-extract/src/image.rs's list_metadata uses the
# same epoch conversion.
_FILETIME_EPOCH_DELTA_TICKS = 116_444_736_000_000_000


def _ticks_to_epoch_ns(ticks: object) -> int:
    return 0 if ticks is None else (int(ticks) - _FILETIME_EPOCH_DELTA_TICKS) * 100


def _os_error(code: int, path: str) -> OSError:
    # Both listing backends encode Windows CRT errno as a negative number,
    # keeping it distinct from Win32 error codes.
    if os.name == "nt" and code >= 0:
        # Windows converts the native code to the corresponding errno/subclass.
        from ctypes import FormatError

        return OSError(0, FormatError(code).strip(), path, code)
    number = -code if os.name == "nt" else code
    return OSError(number, os.strerror(number), path)


def _code(exc: OSError) -> int:
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror
    number = exc.errno or errno.EIO
    return -number if os.name == "nt" else number


class _DirectoryListing(list):
    def __init__(self):
        super().__init__()
        self.inventory: dict[str, os.DirEntry[str]] = {}


def _list_dir(directory: Path):
    entries = _DirectoryListing()
    try:
        with os.scandir(directory) as iterator:
            for item in iterator:
                try:
                    # Windows DirEntry.stat may omit inode and device; providers
                    # expect the complete result that the old snapshot's lstat supplied.
                    info = os.lstat(item.path) if os.name == "nt" else item.stat(follow_symlinks=False)
                    entries.append((item.name, info, None))
                    if os.name == "nt":
                        entries.inventory[item.name] = item
                except OSError as exc:
                    entries.append((item.name, None, _code(exc)))
                    entries.inventory[item.name] = item
        return entries, None
    except OSError as exc:
        return entries, _code(exc)


def _inventory_dirents(directory: Path, names):
    # The providers need full lstat results, but the files stage used FindFirstFile
    # metadata on Windows, and d_type on Unix even when lstat failed. Python
    # already has those DirEntries; native listing rows carry only lstat.
    if isinstance(names, _DirectoryListing):
        return names.inventory
    needed = {name for name, info, _ in names if info is None or os.name == "nt"}
    entries = {}
    if needed:
        try:
            with os.scandir(directory) as listing:
                for item in listing:
                    if item.name in needed:
                        entries[item.name] = item
        except OSError:
            pass  # Retain any entries returned before the listing failed.
    return entries


class Entry(NamedTuple):
    """Provider lstat and, where it differs, the files walk's directory entry."""

    path: str
    info: os.stat_result | None
    error: int | None
    visible: bool
    dirent: os.DirEntry[str] | None = None

    @property
    def name(self) -> str:
        return os.path.basename(self.path)

    def is_symlink(self) -> bool:
        if self.dirent is not None:
            return self.dirent.is_symlink()
        return stat.S_ISLNK(self.stat().st_mode)

    def stat(self, *, follow_symlinks: bool = False) -> os.stat_result:
        if self.dirent is not None and (not follow_symlinks or self.info is None):
            return self.dirent.stat(follow_symlinks=follow_symlinks)
        if self.info is None:
            if self.error is None:
                raise OSError(errno.EIO, os.strerror(errno.EIO), self.path)
            raise _os_error(self.error, self.path)
        if follow_symlinks and info_is_link(self.info):
            return os.stat(self.path)
        return self.info

    def _dirent_is_link(self) -> bool:
        if self.info is not None:
            return info_is_link(self.info)
        # On Unix the no-follow d_type check already excludes symlinks.
        return os.name == "nt" and info_is_link(self.dirent.stat(follow_symlinks=False))

    def is_dir(self, *, follow_symlinks: bool = False) -> bool:
        if self.dirent is not None:
            return self.dirent.is_dir(follow_symlinks=follow_symlinks) and (
                follow_symlinks or not self._dirent_is_link()
            )
        info = self.stat(follow_symlinks=follow_symlinks)
        return stat.S_ISDIR(info.st_mode) and (follow_symlinks or not info_is_link(info))

    def is_file(self, *, follow_symlinks: bool = False) -> bool:
        if self.dirent is not None:
            return self.dirent.is_file(follow_symlinks=follow_symlinks) and (
                follow_symlinks or not self._dirent_is_link()
            )
        info = self.stat(follow_symlinks=follow_symlinks)
        return stat.S_ISREG(info.st_mode) and (follow_symlinks or not info_is_link(info))


class _DirectoryEntries:
    """Keep the directory path once, and the usual child as just name -> lstat."""

    __slots__ = ("children", "directory")

    def __init__(self, directory: str):
        self.directory = directory
        self.children: dict[str, os.stat_result | Entry] = {}

    def add(self, name: str, entry: Entry) -> None:
        # The uncommon cases carry a listing error, a pruning decision or a
        # Windows DirEntry. Keep all of that information for their consumers.
        name = sys.intern(name)
        if entry.visible and entry.info is not None and entry.dirent is None:
            self.children[name] = entry.info
        else:
            self.children[name] = entry

    def _entry(self, name: str, child: os.stat_result | Entry) -> Entry:
        if isinstance(child, Entry):
            return child
        return Entry(os.path.join(self.directory, name), child, None, True)

    def get(self, name: str) -> Entry | None:
        child = self.children.get(name)
        return None if child is None else self._entry(name, child)

    def __iter__(self) -> Iterator[Entry]:
        for name, child in self.children.items():
            yield self._entry(name, child)

    def __len__(self) -> int:
        return len(self.children)


class _JunctionDirectory(Entry):
    """An internal mount-point entry with an admitted, cycle-free target listing."""

    def is_dir(self, *, follow_symlinks: bool = False) -> bool:
        return True


class _JunctionEntries:
    def __init__(self, directory: str, originals: _DirectoryEntries):
        self.directory = directory
        self.originals = originals

    def get(self, name: str) -> Entry | None:
        entry = self.originals.get(name)
        return entry._replace(path=os.path.join(self.directory, name)) if entry else None

    def __iter__(self):
        for original in self.originals:
            yield original._replace(path=os.path.join(self.directory, os.path.basename(original.path)))


def _absolute(path: Path) -> str:
    # Lexically collapsing ".." across a symlink can identify the wrong file.
    if ".." in path.parts:
        return os.path.realpath(path)
    return str(path) if path.is_absolute() else os.path.abspath(path)


def _below(path: str, root: str) -> bool:
    # Path equality on Windows folds case even inside a case-sensitive NTFS directory.
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _synthetic_stat_result(*, is_dir: bool, size: int, modified_ticks: object, accessed_ticks: object) -> os.stat_result:
    """A fabricated ``os.stat_result`` for a path that exists only in a catalog row: not backed
    by any real inode, so its device/inode are 0 (never aliased to a real file's identity)."""
    mode = (stat.S_IFDIR | 0o755) if is_dir else (stat.S_IFREG | 0o644)
    mtime_ns = _ticks_to_epoch_ns(modified_ticks)
    atime_ns = _ticks_to_epoch_ns(accessed_ticks) if accessed_ticks is not None else mtime_ns
    atime, mtime = atime_ns / 1e9, mtime_ns / 1e9
    base = (mode, 0, 0, 1, 0, 0, size, atime_ns // 1_000_000_000, mtime_ns // 1_000_000_000, mtime_ns // 1_000_000_000)
    extra = {
        "st_atime": atime, "st_mtime": mtime, "st_ctime": mtime,
        "st_atime_ns": atime_ns, "st_mtime_ns": mtime_ns, "st_ctime_ns": mtime_ns,
    }
    return os.stat_result(base, extra)


def _data_reparse_directory(info: os.stat_result) -> bool:
    tag = getattr(info, "st_reparse_tag", 0)
    return stat.S_ISDIR(info.st_mode) and bool(tag) and not tag & REPARSE_TAG_NAME_SURROGATE
