"""Replace a file so a reader, a crash or a power cut leaves the old file or the new one, never a partial one.

WHY: case.json, report exports, audit receipts and analysis checkpoints were each written either in
place (a crash mid-write left a truncated file) or through one of two temp-file helpers with
different durability. Every one of them now goes through :func:`atomic_write`: a uniquely named
temp file in the same folder, flushed and fsync-ed, ``os.replace``-d over the target (retried
while Windows refuses because a reader holds it), then the folder entry fsync-ed on POSIX.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import IO, Any

from .json_safe import json_default

LOGGER = logging.getLogger(__name__)

REPLACE_ATTEMPTS = 20
REPLACE_RETRY_SECONDS = 0.05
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


def atomic_write(
    path: Path, fill: Callable[[IO[Any]], None], *, binary: bool = False, attempts: int = REPLACE_ATTEMPTS
) -> None:
    """Replace ``path`` with what ``fill`` writes to a temp file handle (UTF-8 text, or bytes when ``binary``).

    The temp file is uniquely named in ``path``'s folder (concurrent writers never share it) and is
    removed when anything fails; temp files of ``path`` older than :data:`STALE_TEMP_SECONDS` (a
    killed writer's) are removed first. The parent folder is created when missing.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    _remove_stale_temps(path)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        if binary:
            handle: IO[Any] = temporary.open("xb", buffering=WRITE_BUFFER_BYTES)
        else:
            handle = temporary.open("x", encoding="utf-8", buffering=WRITE_BUFFER_BYTES)
        with handle:
            fill(handle)
            handle.flush()
            os.fsync(handle.fileno())
        for attempt in range(attempts):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                # WHY: Windows refuses to replace an evidence file another reader holds open.
                if attempt == attempts - 1:
                    raise
                time.sleep(REPLACE_RETRY_SECONDS)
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
