"""An exclusive lock shared by every process on this machine (``flock`` on POSIX, ``msvcrt.locking`` on Windows).

WHY: the web server and the CLI both load, change and save the same case JSON; a lock held only
inside one process let a CLI ``case`` write and a console write drop each other's change.
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

if os.name == "nt":
    import msvcrt
else:
    import fcntl

LOCK_POLL_SECONDS = 0.02


class FileLockTimeout(TimeoutError):
    """Another process (or thread) held the lock longer than the caller waits."""


def _try_lock(descriptor: int) -> bool:
    try:
        if os.name == "nt":
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock(descriptor: int) -> None:
    if os.name == "nt":
        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(descriptor, fcntl.LOCK_UN)


@contextmanager
def exclusive_file_lock(lock_path: Path, *, timeout: float) -> Iterator[None]:
    """Hold the exclusive lock on ``lock_path`` (created when missing) for the ``with`` body.

    The lock belongs to this open of the file, so two threads of one process exclude each other
    too. The lock file is left in place: removing it would let a waiter lock a file no longer on
    disk. :class:`FileLockTimeout` after ``timeout`` seconds of waiting.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        deadline = time.monotonic() + timeout
        while not _try_lock(descriptor):
            if time.monotonic() >= deadline:
                raise FileLockTimeout(f"{lock_path}: another writer held the lock for over {timeout:g} s")
            time.sleep(LOCK_POLL_SECONDS)
        try:
            yield
        finally:
            _unlock(descriptor)
    finally:
        os.close(descriptor)
