"""Evidence files that a collector opened and could not read, also where the collector itself says nothing about them.

A collector skips a file that does not open, which is right for a file it only looks at in passing and wrong for the one that
holds its records. Which of both it was is not known here, so every such file is named and the step does not count as complete.
"""

from __future__ import annotations

import errno
import os
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from .read_log import end_reading

_state = threading.local()
_NOT_THE_FILE = frozenset({errno.ENOENT, errno.ENOTDIR, errno.EISDIR, errno.ENOSPC})
"""What a failed read does not say about an evidence file: it is not there, or the other end of a copy is full."""
_hooked = False


class ReadWatch:
    """The files below ``root`` that one collector opened, and those that a shared reader could not read."""

    def __init__(self, root: Path, *, opened: bool = True, kind: str = "") -> None:
        self.kind = kind
        self._below = _folded(root) + os.sep
        self._keeps_opened = opened
        self._opened: dict[str, None] = {}
        self._failed: dict[str, OSError] = {}
        self._damaged: dict[str, bool] = {}
        self.passed_over: dict[str, tuple[Path, OSError]] = {}
        """The files that ended the collector, by :func:`_folded` name; it is run again without them."""

    def unread(self, begins_wrong: Callable[[Path, bytes], bool] = lambda _path, _head: False) -> Iterator[tuple[Path, OSError]]:
        """Every opened file that cannot be read, with its error.

        An opened file of which ``begins_wrong(path, first 512 bytes)`` is true is noted with :func:`note_damaged_start`."""
        from . import collection_index

        found = {_folded(path): (Path(path), exc) for path, exc in self._failed.items()}
        for name in self._opened:
            folded = _folded(name)
            if folded in found or not folded.startswith(self._below):
                continue
            path = Path(name)
            try:
                if collection_index.head_unread(path):
                    with open(name, "rb") as stream:
                        head = stream.read(512)
                else:
                    head = collection_index.read_head(path, 512)
            except OSError as exc:
                if exc.errno not in _NOT_THE_FILE and not path.is_dir():
                    found[folded] = path, exc
                continue
            if begins_wrong(path, head):
                self._damaged.setdefault(os.path.abspath(name), True)
        yield from (item for folded, item in found.items() if folded.startswith(self._below))

    def refused(self) -> dict[str, OSError]:
        """The files that a shared reader could not read, with the error."""
        return {name: exc for name, exc in self._failed.items() if _folded(name).startswith(self._below)}

    def damaged_starts(self) -> list[tuple[Path, bool]]:
        """The files noted with :func:`note_damaged_start` (true) or :func:`note_unknown_start` (false)."""
        return [(Path(name), damaged) for name, damaged in self._damaged.items()]


def refused_read(path: Path) -> OSError | None:
    """The error with which the system refuses to read a file, or a part of the same database beside it; ``None`` for one
    that can be read, is empty, is a folder or is not there."""
    if path.is_dir():
        return None
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            with open(f"{path}{suffix}", "rb") as stream:
                stream.read(1)
        except OSError as exc:
            if exc.errno not in _NOT_THE_FILE:
                return exc
        except ValueError:
            return None
    return None


def _folded(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(path))


@contextmanager
def watching(root: Path, *, opened: bool = True, kind: str = "") -> Iterator[ReadWatch]:
    """Watch what this thread, and the threads that :func:`adopt` its watch, read of the evidence in ``root``.

    Without ``opened`` only the failures that a shared reader reports are kept."""
    global _hooked
    if not _hooked:
        _hooked = True
        sys.addaudithook(_opening)
    before = current_watch()
    _state.watch = watch = ReadWatch(root, opened=opened, kind=kind)
    try:
        yield watch
    finally:
        end_reading()
        _state.watch = before


def current_watch() -> ReadWatch | None:
    return getattr(_state, "watch", None)


@contextmanager
def adopt(watch: ReadWatch | None) -> Iterator[None]:
    """Count what a helper thread reads to the collector that started it."""
    before = current_watch()
    _state.watch = watch
    try:
        yield
    finally:
        end_reading()
        _state.watch = before


def note_opened(path: str | os.PathLike[str]) -> None:
    """A collector asked for the content of ``path``."""
    watch = current_watch()
    if watch is not None and watch._keeps_opened:
        watch._opened[os.fspath(path)] = None


def note_unread(path: str | os.PathLike[str], exc: OSError) -> None:
    """A shared reader could not read ``path``, or not to its end."""
    watch = current_watch()
    if watch is not None and exc.errno not in _NOT_THE_FILE:
        watch._failed.setdefault(os.fspath(path), exc)


def note_damaged_start(path: str | os.PathLike[str]) -> None:
    """The name and place of ``path`` make it evidence of a known format, but it does not begin as that format does.

    WHY: provenance: a file that was written while it was read ends its reader too, and that is told of it, not damage."""
    watch, stopped = current_watch(), sys.exc_info()[1]
    if watch is not None and type(stopped).__name__ not in ("ChangedDuringCollectionError", "SqliteSourceChangedError"):
        watch._damaged[os.path.abspath(path)] = True


def note_unknown_start(path: str | os.PathLike[str]) -> None:
    """The name and place of ``path`` make it a database of a known program, but it does not begin as one: encrypted or damaged."""
    watch = current_watch()
    note_zeroed_start(path)
    if watch is not None:
        watch._damaged.setdefault(os.path.abspath(path), False)


def note_zeroed_start(path: str | os.PathLike[str]) -> None:
    """:func:`note_damaged_start` for a file that can be encrypted: only a start of zeros, which no cipher and no format gives."""
    try:
        with open(path, "rb") as stream:
            start = stream.read(512)
    except OSError:
        return
    if start and not any(start):
        note_damaged_start(path)


def _opening(event: str, arguments: tuple[object, ...]) -> None:
    if event == "open" and current_watch() is not None and isinstance(arguments[0], (str, os.PathLike)):
        note_opened(arguments[0])
