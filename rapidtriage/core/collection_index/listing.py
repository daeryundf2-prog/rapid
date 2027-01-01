"""Directory listings and the entries the index keeps of them."""

from __future__ import annotations

import errno
import functools
import marshal
import os
import stat
import zlib
from array import array
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

from ..link_safe_walk import REPARSE_TAG_NAME_SURROGATE, info_is_link
from ..packed_stat import PackedStat, packed_stat, unpacked_stat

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


class _DirectoryListing:
    """One listed folder as ``(name, lstat, error)`` rows, like those of the native walker."""

    def __init__(self, entries: _DirectoryEntries) -> None:
        self.entries = entries

    def __iter__(self) -> Iterator[tuple[str, os.stat_result | None, int | None]]:
        return ((entry.name, entry.info, entry.error) for entry in self.entries)

    def __len__(self) -> int:
        return len(self.entries)


def _list_dir(directory: Path) -> tuple[_DirectoryListing, int | None]:
    entries = _DirectoryEntries(str(directory))
    try:
        with os.scandir(directory) as iterator:
            for item in iterator:
                path = os.path.join(entries.directory, item.name)
                try:
                    # Windows DirEntry.stat may omit inode and device; providers
                    # expect the complete result that the old snapshot's lstat supplied.
                    info = os.lstat(item.path) if os.name == "nt" else item.stat(follow_symlinks=False)
                    entries.add(item.name, Entry(path, info, None, True, item if os.name == "nt" else None))
                except OSError as exc:
                    entries.add(item.name, Entry(path, None, _code(exc), True, item))
        return _DirectoryListing(entries.finished()), None
    except OSError as exc:
        return _DirectoryListing(entries.finished()), _code(exc)


def _inventory_dirents(directory: Path, names):
    # The providers need full lstat results, but the files stage used FindFirstFile
    # metadata on Windows, and d_type on Unix even when lstat failed. Python
    # already has those DirEntries; native listing rows carry only lstat.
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


class _ListedEntry:
    """What a Windows directory entry that is no link says, without the handle-sized object of ``os.scandir``."""

    __slots__ = ("info", "path")

    def __init__(self, path: str, info: os.stat_result) -> None:
        self.path, self.info = path, info

    @property
    def name(self) -> str:
        return os.path.basename(self.path)

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        return self.info

    def is_symlink(self) -> bool:
        return False

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        return stat.S_ISDIR(self.info.st_mode)

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        return not stat.S_ISDIR(self.info.st_mode)


_IDENTITY = slice(1, 4)
"""Place of the file number, device and link count in a stat result."""
_VISIBLE, _LISTED, _APART, _WHOLE = 1, 2, 4, 8
"""Of one packed child: not pruned; with a directory entry that differs in its missing identity only; with one whose attributes
follow; not packed at all."""


def _without_identity(info: os.stat_result) -> tuple[object, object]:
    shown, added = info.__reduce__()[1]  # type: ignore[misc]
    return (*shown[: _IDENTITY.start], 0, 0, 0, *shown[_IDENTITY.stop :]), added


class _DirectoryEntries:
    """The children of one directory in the order of its listing, packed a few thousand at a time.

    A disk has millions of files, and one folder can hold more than a million of them."""

    __slots__ = ("count", "directory", "layout", "parts", "pending", "places", "whole")

    _PART = 4096

    def __init__(self, directory: str):
        self.directory = directory
        self.pending: list[tuple[str, Entry]] = []
        self.parts: list[bytes] = []
        self.whole: dict[str, Entry] = {}
        """The uncommon children: a link, a listing error, attributes that do not fit."""
        self.layout: tuple[str, ...] = ()
        self.places = array("Q")
        """Of a directory with several parts, sorted: 48 bits of the hash of a name, then 16 of its part."""
        self.count = 0

    def add(self, name: str, entry: Entry) -> None:
        self.pending.append((name, entry))
        if len(self.pending) == self._PART:
            self._pack()

    def finished(self) -> _DirectoryEntries:
        """The entries, once the last one was added."""
        if self.pending:
            self._pack()
        if len(self.parts) > 1:
            self.places = array("Q", sorted(
                (hash(name) & _HASH) << 16 | number for number in range(len(self.parts)) for name in _opened(self, number).places
            ))
        return self

    def _pack(self) -> None:
        names, kinds, values = [], bytearray(), []
        for name, entry in self.pending:
            kind = _VISIBLE if entry.visible else 0
            stored: list[object] = []
            if entry.info is not None and entry.error is None and not info_is_link(entry.info):
                stored.append(packed_stat(entry.info))
                if entry.dirent is not None:
                    listed = entry.dirent.stat(follow_symlinks=False)
                    same = listed.__reduce__()[1] == _without_identity(entry.info)
                    kind |= _LISTED if same else _APART
                    # WHY: evidence: the folder above keeps older times and sizes of a folder or an open file than the file itself.
                    if not same:
                        stored.append(packed_stat(listed))
            if stored and not self.layout and isinstance(stored[0], PackedStat):
                self.layout = stored[0].names
            if stored and all(isinstance(kept, PackedStat) and kept.names == self.layout for kept in stored):
                values += [kept.values for kept in stored]  # type: ignore[attr-defined]
            else:
                self.whole[name] = entry
                kind = _WHOLE
            names.append(name)
            kinds.append(kind)
        self.count += len(names)
        self.parts.append(zlib.compress(marshal.dumps((names, bytes(kinds), b"".join(values))), 1))
        self.pending = []

    def _part_numbers(self, name: str) -> Iterable[int]:
        if len(self.parts) < 2:
            return range(len(self.parts))
        first = (hash(name) & _HASH) << 16
        return {place & 0xFFFF for place in self.places[bisect_left(self.places, first) : bisect_left(self.places, first + (1 << 16))]}

    def get(self, name: str) -> Entry | None:
        for number in self._part_numbers(name):
            part = _opened(self, number)
            if (place := part.places.get(name)) is not None:
                return part.entry(name, *place)
        return None

    def __iter__(self) -> Iterator[Entry]:
        for number in range(len(self.parts)):
            part = _opened(self, number)
            for name, place in part.places.items():
                yield part.entry(name, *place)

    def names(self) -> Iterator[str]:
        for number in range(len(self.parts)):
            yield from _opened(self, number).places

    def __len__(self) -> int:
        return self.count


_HASH = (1 << 48) - 1


class _Part:
    """Some unpacked children of a directory that is being read."""

    __slots__ = ("owner", "places", "values")

    def __init__(self, owner: _DirectoryEntries, number: int) -> None:
        self.owner = owner
        names, kinds, self.values = marshal.loads(zlib.decompress(owner.parts[number]))
        self.places: dict[str, tuple[int, int]] = {}
        stored = 0
        for name, kind in zip(names, kinds, strict=True):
            self.places[name] = kind, stored
            stored += 0 if kind == _WHOLE else 2 if kind & _APART else 1

    def entry(self, name: str, kind: int, number: int) -> Entry:
        if kind == _WHOLE:
            return self.owner.whole[name]
        path = os.path.join(self.owner.directory, name)
        info = unpacked_stat(self.owner.layout, self.values, number)
        dirent = None
        if kind & _LISTED:
            shown, added = _without_identity(info)
            dirent = _ListedEntry(path, os.stat_result(shown, added))  # type: ignore[arg-type]
        elif kind & _APART:
            dirent = _ListedEntry(path, unpacked_stat(self.owner.layout, self.values, number + 1))
        return Entry(path, info, None, bool(kind & _VISIBLE), dirent)  # type: ignore[arg-type]


@functools.lru_cache(maxsize=64)
def _opened(entries: _DirectoryEntries, number: int) -> _Part:
    # WHY: evidence: collectors ask for the files of a folder one after another, each many times.
    return _Part(entries, number)


def forget_opened() -> None:
    _opened.cache_clear()


class IndexedListing:
    """The entries of a directory for a walk, without an object for each of them at the same time."""

    def __init__(self, entries: _DirectoryEntries, kept: Callable[[Entry], bool]) -> None:
        self._entries, self._kept = entries, kept

    def __iter__(self) -> Iterator[Entry]:
        return filter(self._kept, self._entries)

    def by_name(self) -> Iterator[Entry]:
        return filter(self._kept, filter(None, map(self._entries.get, sorted(self._entries.names()))))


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


def _data_reparse_directory(info: os.stat_result) -> bool:
    tag = getattr(info, "st_reparse_tag", 0)
    return stat.S_ISDIR(info.st_mode) and bool(tag) and not tag & REPARSE_TAG_NAME_SURROGATE
