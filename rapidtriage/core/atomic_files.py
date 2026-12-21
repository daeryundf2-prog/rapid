"""Replace a file so a reader, a crash or a power cut leaves the old file or the new one, never a partial one.

WHY: evidence records (case.json, report exports and their manifests, audit receipts, export and
extract manifests, artifact record JSONL, backup/columnar/NTFS manifests, the case catalog, job
state, E01/raw-image checkpoints, carving and extraction records, run progress and control files,
search indexes and hash sets) were each written either in place (a crash mid-write left a truncated
file) or through one of several hand-rolled temp-file helpers with different durability and retry
rules. Every whole-file write the ``rapidtriage`` package makes itself now goes through this module:

* :func:`atomic_write` (and its ``_bytes`` / ``_text`` / ``_json`` forms) for a writer that writes
  into a file handle;
* :func:`atomic_output` for a writer that needs a file name (SQLite, a carving tool, a stream);
* :func:`publish_file` underneath both: a finished temp file in the target's folder is flushed to
  disk, ``os.replace``-d over the target (retried while Windows refuses because a reader holds it),
  then the folder entry is flushed on POSIX.

The only other such writes are the append-only journals, scratch spools that are deleted after use,
exclusive-create files and rename-asides listed with a reason in
``tests/test_atomic_evidence_writes.py`` (``EXCEPTIONS``); that test scans every module of the
package for ``write_text``/``write_bytes``/write-mode ``open``/``fdopen``/``os.replace``/
``os.rename``/``Path.replace``/``Path.rename`` and fails on any other. Outside what that scan can
see: ``shutil`` copies of source files into a work or backup folder, SQLite databases opened by
name, and files a third-party library writes by name (pyarrow Parquet in the columnar benchmark);
the artifact export workbook is saved by openpyxl into an :func:`atomic_output` temp name.

Text is written as UTF-8 with ``\\n`` line endings on every platform (``newline="\\n"`` unless a
caller asks otherwise), so the bytes on disk, and a hash taken of them, do not depend on the OS.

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

# WHY: every replace/read retry budget lives here so evidence, progress, and terminal checkpoint writers cannot drift apart.
REPLACE_ATTEMPTS = 20
REPLACE_RETRY_SECONDS = 0.05
# WHY: a progress checkpoint is rewritten about once a second; when a reader holds it open (Windows) a few tries then skipping
# that update keeps evidence processing moving, and the next write carries the same counts. Checkpoint reads use the same budget.
PROGRESS_REPLACE_ATTEMPTS = 5
# WHY: a terminal analysis checkpoint is the run's final verdict record, so it retries longer before falling back to a side file.
TERMINAL_REPLACE_ATTEMPTS = 40
# WHY: a waiting replace (``wait_seconds``) of an evidence file backs off to at most this between tries.
REPLACE_MAX_BACKOFF_SECONDS = 1.0
STALE_TEMP_SECONDS = 3600
# WHY: a folder that receives thousands of evidence files (carved extracts, recovered streams) was rescanned on every write
# (quadratic); a folder is now scanned at most once per this interval, removing the stale temps of the file being written.
STALE_SWEEP_INTERVAL_SECONDS = 600.0
_SWEPT_FOLDERS_LIMIT = 4096
# WHY: a large CLI result (tens of MB of JSON) is streamed into the temp file in byte buffers, not built as one string.
WRITE_BUFFER_BYTES = 4 * 1024 * 1024
_ATOMIC_TEMP_SUFFIX = re.compile(r"\.[0-9a-f]{32}\.tmp")
_swept_folders: dict[str, float] = {}


def _remove_stale_temps(path: Path) -> None:
    """Best-effort removal of ``.<name>.<uuid>.tmp`` files a killed writer of ``path`` left (each folder at most once per interval).

    Only ``path``'s own temps are removed: another file's temp may belong to a long write still running.
    """
    now = time.monotonic()
    key = str(path.parent)
    last = _swept_folders.get(key)
    if last is not None and now - last < STALE_SWEEP_INTERVAL_SECONDS:
        return
    if len(_swept_folders) >= _SWEPT_FOLDERS_LIMIT:
        _swept_folders.clear()
    _swept_folders[key] = now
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
    newline: str | None = "\n",
    attempts: int = REPLACE_ATTEMPTS,
) -> None:
    """Replace ``path`` with what ``fill`` writes to a temp file handle (UTF-8 text, or bytes when ``binary``).

    ``newline`` is the text handle's ``newline``: ``"\\n"`` by default, so a text file has the same bytes
    on Windows as on POSIX; ``""`` for a ``csv`` writer that writes its own ``\\r\\n``. ``path``'s own temp
    files older than :data:`STALE_TEMP_SECONDS` (a killed writer's) are removed first (its folder is scanned
    at most once per :data:`STALE_SWEEP_INTERVAL_SECONDS`). The parent folder is created when missing.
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
    """:func:`atomic_write` of ``text`` as UTF-8 with ``\\n`` line endings (the same bytes on every platform)."""
    atomic_write(path, lambda handle: handle.write(text), attempts=attempts)


def atomic_write_json(
    path: Path, payload: Mapping[str, object], *, indent: int | None = 2, attempts: int = REPLACE_ATTEMPTS
) -> None:
    """:func:`atomic_write` of ``payload`` as JSON (non-ASCII kept, :func:`json_default`) plus a final newline."""

    def fill(handle: IO[Any]) -> None:
        json.dump(payload, handle, ensure_ascii=False, indent=indent, default=json_default)
        handle.write("\n")

    atomic_write(path, fill, attempts=attempts)
