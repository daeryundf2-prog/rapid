"""Bind a run's approved input to the object opened by its consumer."""

from __future__ import annotations

import datetime as dt
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from .link_safe_walk import info_is_link

FileIdentity = tuple[int, int, int, int, int]


def _identity(info: os.stat_result) -> FileIdentity:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, stat.S_IFMT(info.st_mode))


@contextmanager
def approved_parent_fd(path: Path) -> Iterator[int | None]:
    """Pin each directory of an absolute, canonical path without following links."""
    if not path.is_absolute() or ".." in path.parts:
        raise OSError(f"Expected absolute approved input path: {path}")
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        # Windows exposes name-surrogate reparse points via lstat. The opened
        # file's identity is checked before the consumer can read any bytes.
        for parent in reversed(path.parents):
            if info_is_link(parent.lstat()):
                raise OSError(f"Link in approved input path: {parent}")
        yield None
        return
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def approve_path(path: Path, *, dir_fd: int | None = None) -> FileIdentity:
    if dir_fd is not None:
        info = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False)
    else:
        with approved_parent_fd(path) as parent:
            info = (path.lstat() if parent is None
                    else os.stat(path.name or ".", dir_fd=parent, follow_symlinks=False))
    if not info.st_ino:
        raise OSError(f"Filesystem returned no file identity: {path}")
    if info_is_link(info) or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        raise OSError(f"Expected regular file or directory, refusing link or special input: {path}")
    return _identity(info)


@contextmanager
def open_approved(path: Path, expected: FileIdentity | None = None) -> Iterator[BinaryIO]:
    """Yield checked bytes, then verify that both fd and directory entry still match."""
    identity = expected if expected is not None else approve_path(path)
    with approved_parent_fd(path) as parent:
        with open_in_directory(path, parent, identity) as stream:
            yield stream


@contextmanager
def open_in_directory(path: Path, dir_fd: int | None, expected: FileIdentity) -> Iterator[BinaryIO]:
    """``open_approved`` for a file whose directory is already pinned as ``dir_fd``.

    One open relative to the pinned directory instead of a walk of every path
    component (a folder feed has thousands of members); ``dir_fd=None`` (no
    ``dir_fd`` support) opens by path after an ``lstat`` identity check.
    """
    if not stat.S_ISREG(expected[4]):
        raise OSError(f"Expected approved regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    if dir_fd is None:
        if approve_path(path) != expected:
            raise OSError(f"Approved input changed: {path}")
        fd = os.open(path, flags)
    else:
        fd = os.open(path.name, flags, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        if _identity(os.fstat(fd)) != expected:
            raise OSError(f"Approved input changed before reading: {path}")
        yield stream
        if _identity(os.fstat(fd)) != expected or approve_path(path, dir_fd=dir_fd) != expected:
            raise OSError(f"Approved input changed during reading: {path}")


def input_record(path: Path, label: str, identity: FileIdentity, digest: str) -> dict[str, object]:
    return {
        "path": str(path), "label": label, "size": identity[2], "sha256": digest,
        "modified_at": dt.datetime.fromtimestamp(identity[3] / 1e9, tz=dt.timezone.utc).isoformat(),
    }


def same_directory(expected: FileIdentity, current: FileIdentity) -> bool:
    """The same directory (dev, inode, type): its size and mtime change with every entry added."""
    return current[:2] == expected[:2] and current[4] == expected[4]


@contextmanager
def approved_directory(path: Path, expected: FileIdentity) -> Iterator[int | None]:
    """Pin a directory for relative operations, checking on entry and exit that it is the same directory."""
    if not stat.S_ISDIR(expected[4]) or not same_directory(expected, approve_path(path)):
        raise OSError(f"Approved directory changed: {path}")
    with approved_parent_fd(path) as parent:
        if parent is None or os.listdir not in os.supports_fd:
            yield None
        else:
            fd = os.open(path.name or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                if not same_directory(expected, _identity(os.fstat(fd))):
                    raise OSError(f"Approved directory changed before open: {path}")
                yield fd
            finally:
                os.close(fd)
    if not same_directory(expected, approve_path(path)):
        raise OSError(f"Approved directory changed while open: {path}")
