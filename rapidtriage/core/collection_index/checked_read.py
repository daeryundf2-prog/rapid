"""Reads that verify a file is still the one the listing saw."""

from __future__ import annotations

import errno
import hashlib
import io
import os
import stat
import weakref
from pathlib import Path
from typing import BinaryIO

from ..link_safe_walk import info_is_link
from .listing import _code

HEAD_BYTES = 4096


# Distinct from positive system error codes and negative Windows CRT errno.
CHANGED_DURING_COLLECTION = -(1 << 30)


class ChangedDuringCollectionError(OSError):
    def __init__(self, path):
        super().__init__(errno.EIO, "file changed during collection", os.fspath(path))


def check_version(path: Path, current: os.stat_result, expected: os.stat_result) -> None:
    if (
        not stat.S_ISREG(current.st_mode)
        or info_is_link(current)
        or not os.path.samestat(current, expected)
        or current.st_size != expected.st_size
        or current.st_mtime_ns != expected.st_mtime_ns
    ):
        raise ChangedDuringCollectionError(path)


def _open_nofollow(path, flags):
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))


def _check_descriptor(path, descriptor, expected):
    try:
        current = os.fstat(descriptor)
    except OSError as exc:
        raise ChangedDuringCollectionError(path) from exc
    check_version(path, current, expected)


def checked_open(path, expected, mode="rb", buffering=-1, encoding=None, errors=None, newline=None,
                 *, source_path=None, on_changed=None):
    # Keep the logical name on the stream even when an admitted link opens
    # through its physical path. io.open handles all mode/buffering validation.
    def opener(_name, flags):
        if not hasattr(os, "O_NOFOLLOW"):
            check_version(path, os.lstat(path), expected)
        try:
            descriptor = _open_nofollow(path, flags)
        except OSError as exc:
            if exc.errno is not None and exc.errno == getattr(errno, "ELOOP", None):
                raise ChangedDuringCollectionError(path) from exc
            check_version(path, os.lstat(path), expected)
            raise
        try:
            _check_descriptor(path, descriptor, expected)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    name = path if source_path is None else source_path
    try:
        stream = open(name, mode, buffering, encoding, errors, newline, opener=opener)
    except ChangedDuringCollectionError:
        if on_changed is not None:
            on_changed(name)
        raise

    # BufferedReader and TextIOWrapper both close their raw FileIO, including
    # after detach(). Keep native IO types and avoid retaining a bound method
    # or the stream in its own callback, so refcount-based close still works.
    buffer = stream.buffer if isinstance(stream, io.TextIOWrapper) else stream
    raw = buffer.raw if isinstance(buffer, io.BufferedReader) else buffer
    raw_ref = weakref.ref(raw)
    close = type(raw).close

    def checked_close():
        handle = raw_ref()
        if handle is None or handle.closed:
            return
        try:
            _check_descriptor(path, handle.fileno(), expected)
        except ChangedDuringCollectionError:
            if on_changed is not None:
                on_changed(name)
            raise
        finally:
            close(handle)

    raw.close = checked_close
    return stream


def native_file_handle(stream: BinaryIO) -> int:
    descriptor = stream.fileno()
    if os.name == "nt":
        import msvcrt

        return msvcrt.get_osfhandle(descriptor)
    return descriptor


def _scan_file(job, native_reader=None):
    path, hash_full, *stats = job
    head = b""
    head_complete = False
    try:
        # Direct users of the native batch API can also submit (path, hash)
        # pairs. The index always supplies its original enumeration stat.
        expected = stats[0] if stats else os.lstat(path)
        with checked_open(path, expected) as handle:
            if native_reader is not None:
                return native_reader(native_file_handle(handle), hash_full)
            head = handle.read(HEAD_BYTES)
            if head.startswith(b"MZ"):
                end = int.from_bytes(head[60:64], "little") + 4
                if len(head) == HEAD_BYTES and HEAD_BYTES < end <= 65540:
                    head += handle.read(end - len(head))
            head_complete = True
            if not hash_full:
                return head, None, None, None
            hashers = (
                hashlib.md5(usedforsecurity=False),
                hashlib.sha1(usedforsecurity=False),
                hashlib.sha256(),
            )
            for hasher in hashers:
                hasher.update(head)
            for chunk in iter(lambda: handle.read(256 * 1024), b""):
                for hasher in hashers:
                    hasher.update(chunk)
            return head, tuple(hasher.hexdigest() for hasher in hashers), None, None
    except ChangedDuringCollectionError:
        return b"", None, CHANGED_DURING_COLLECTION, CHANGED_DURING_COLLECTION
    except OSError as exc:
        code = _code(exc)
        return head, None, None if head_complete else code, code if hash_full else None
