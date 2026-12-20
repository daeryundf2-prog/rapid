"""Replace a file so a reader, a crash or a power cut leaves the old file or the new one, never a partial one.

WHY: evidence records (case.json, report exports and their manifests, audit receipts, export and
extract manifests, carving and extraction records, analysis checkpoints, run progress and control
files, search indexes and hash sets) were each written either in place (a crash mid-write left a
truncated file) or through one of several hand-rolled temp-file helpers with different durability
and retry rules. Every one of them now goes through this module:

* :func:`atomic_write` (and its ``_bytes`` / ``_text`` / ``_json`` forms) for a writer that writes
  into a file handle;
* :func:`atomic_output` for a writer that needs a file name (SQLite, a carving tool);
* :func:`publish_file` underneath both: a finished temp file in the target's folder is flushed to
  disk, ``os.replace``-d over the target (retried while Windows refuses because a reader holds it),
  then the folder entry is flushed on POSIX.

Temp files are uniquely named in the target's folder, so concurrent writers never share one, and are
removed when anything fails.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any

from .json_safe import json_default

LOGGER = logging.getLogger(__name__)

REPLACE_ATTEMPTS = 20
REPLACE_RETRY_SECONDS = 0.05
# WHY: a waiting replace (``wait_seconds``) of an evidence file backs off to at most this between tries.
REPLACE_MAX_BACKOFF_SECONDS = 1.0
STALE_TEMP_SECONDS = 3600
# WHY: a large CLI result (tens of MB of JSON) is streamed into the temp file in byte buffers, not built as one string.
WRITE_BUFFER_BYTES = 4 * 1024 * 1024
_ATOMIC_TEMP_SUFFIX = re.compile(r"\.[0-9a-f]{32}\.tmp")


def _remove_stale_temps(path: Path) -> None:
    """Best-effort removal of ``.<name>.<uuid>.tmp`` files a killed writer of ``path`` left behind."""
    prefix = f".{path.name}"
    cutoff = time.time() - STALE_TEMP_SECONDS
    try:
        with os.scandir(path.parent) as entries:
            for entry in entries:
                if not entry.name.startswith(prefix) or not _ATOMIC_TEMP_SUFFIX.fullmatch(entry.name[len(prefix):]):
                    continue
                try:
                    if entry.is_file(follow_symlinks=False) and entry.stat(follow_symlinks=False).st_mtime < cutoff:
                        os.unlink(entry.path)
                except OSError:
                    continue
    except OSError:
        return


def fsync_folder(folder: Path) -> None:
    """Flush ``folder``'s entries (a rename or unlink in it) to disk; a no-op on Windows."""
    # WHY: Windows cannot open a folder for fsync; on POSIX the rename of an evidence file is durable only after its folder entry is flushed.
    if os.name == "nt":
        return
    try:
        handle = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)
    except OSError as exc:
        # WHY: some mounts (FUSE, vboxsf, WSL) refuse a folder fsync with EINVAL after the file was already replaced; the evidence write itself succeeded.
        LOGGER.warning("folder fsync failed after writing in %s: %s", folder, exc)


def _temporary_for(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    _remove_stale_temps(path)
    return path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")


def _replace(temporary: Path, path: Path, *, attempts: int, wait_seconds: float | None) -> None:
    deadline = None if wait_seconds is None else time.monotonic() + wait_seconds
    delay = REPLACE_RETRY_SECONDS
    attempt = 0
    while True:
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            # WHY: Windows refuses to replace an evidence file another reader holds open.
            attempt += 1
            if deadline is None:
                if attempt >= attempts:
                    raise
                time.sleep(REPLACE_RETRY_SECONDS)
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(delay, remaining))
            delay = min(delay * 2, REPLACE_MAX_BACKOFF_SECONDS)


def publish_file(
    temporary: Path, path: Path, *, attempts: int = REPLACE_ATTEMPTS, wait_seconds: float | None = None
) -> None:
    """Make the finished file ``temporary`` (in ``path``'s folder) replace ``path`` durably.

    ``temporary`` is flushed to disk, ``os.replace``-d over ``path`` (``attempts`` tries 50 ms apart
    while Windows refuses, or with ``wait_seconds`` tries backing off up to that long), then the folder
    entry is flushed. On failure ``temporary`` is left for the caller to remove.
    """
    with temporary.open("r+b") as handle:
        os.fsync(handle.fileno())
    _replace(temporary, path, attempts=attempts, wait_seconds=wait_seconds)
    fsync_folder(path.parent)


@contextmanager
def atomic_output(
    path: Path, *, attempts: int = REPLACE_ATTEMPTS, wait_seconds: float | None = None
) -> Iterator[Path]:
    """A temp file name next to ``path`` for a writer that needs a name; on a clean exit it replaces ``path``.

    The temp file is published with :func:`publish_file`; it is removed when the writer or the
    replace fails (``path`` then keeps its previous content). The parent folder is created when missing.
    """
    temporary = _temporary_for(path)
    try:
        yield temporary
        publish_file(temporary, path, attempts=attempts, wait_seconds=wait_seconds)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def atomic_write(
    path: Path,
    fill: Callable[[IO[Any]], None],
    *,
    binary: bool = False,
    newline: str | None = None,
    attempts: int = REPLACE_ATTEMPTS,
) -> None:
    """Replace ``path`` with what ``fill`` writes to a temp file handle (UTF-8 text, or bytes when ``binary``).

    ``newline`` is the text handle's ``newline`` (``None``: the platform's line ending). Temp files of
    ``path`` older than :data:`STALE_TEMP_SECONDS` (a killed writer's) are removed first. The parent
    folder is created when missing.
    """
    temporary = _temporary_for(path)
    try:
        if binary:
            handle: IO[Any] = temporary.open("xb", buffering=WRITE_BUFFER_BYTES)
        else:
            handle = temporary.open("x", encoding="utf-8", newline=newline, buffering=WRITE_BUFFER_BYTES)
        with handle:
            fill(handle)
            handle.flush()
            os.fsync(handle.fileno())
        _replace(temporary, path, attempts=attempts, wait_seconds=None)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    fsync_folder(path.parent)


def atomic_write_bytes(path: Path, data: bytes, *, attempts: int = REPLACE_ATTEMPTS) -> None:
    """:func:`atomic_write` of ``data``."""
    atomic_write(path, lambda handle: handle.write(data), binary=True, attempts=attempts)


def atomic_write_text(path: Path, text: str, *, attempts: int = REPLACE_ATTEMPTS) -> None:
    """:func:`atomic_write` of ``text`` as UTF-8."""
    atomic_write(path, lambda handle: handle.write(text), attempts=attempts)


def atomic_write_json(
    path: Path, payload: Mapping[str, object], *, indent: int | None = 2, attempts: int = REPLACE_ATTEMPTS
) -> None:
    """:func:`atomic_write` of ``payload`` as JSON (non-ASCII kept, :func:`json_default`) plus a final newline."""

    def fill(handle: IO[Any]) -> None:
        json.dump(payload, handle, ensure_ascii=False, indent=indent, default=json_default)
        handle.write("\n")

    atomic_write(path, fill, attempts=attempts)
