from __future__ import annotations

import gc
import hashlib
import json
import sqlite3
import stat
import tempfile
import warnings
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from . import collection_index
from .audit import compute_sha256
from .hash_cache import hash_stream
from .source_bytes import write_all


class SqliteSnapshotError(sqlite3.OperationalError):
    pass


class SqliteScratchError(SqliteSnapshotError, collection_index.ScratchSpaceError):
    """The snapshot's private copy could not be written outside the evidence root: a scratch fault,
    never unreadable evidence. Callers that only know ``SqliteSnapshotError`` still catch it."""


_COPY_CHUNK = 1024 * 1024


def _copy_to_scratch(source: Path, destination: Path) -> None:
    """Copy one SQLite evidence file into the snapshot's private directory. A failed read of the
    evidence raises its own ``OSError``; a failed write (a full scratch disk, a file-size limit) is a
    ``SqliteScratchError``."""
    with source.open("rb") as reader:
        try:
            # WHY: Unbuffered, so a failed write of the copied evidence bytes surfaces in this loop as a
            # scratch fault, never later at close() as a plain OSError.
            writer = destination.open("wb", buffering=0)
        except OSError as exc:
            raise SqliteScratchError.of(exc) from exc
        with writer:
            for chunk in iter(lambda: reader.read(_COPY_CHUNK), b""):
                try:
                    write_all(writer, chunk)
                except OSError as exc:
                    raise SqliteScratchError.of(exc) from exc


JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
_JOURNAL_HEADER_BYTES = 28
_MAX_JOURNAL_HEADER_SCAN = 64


def classify_rollback_journal(path: Path) -> dict[str, object]:
    """Classify a rollback ``-journal`` sidecar without modifying it.

    SQLite treats a journal as hot only when its header carries the journal
    magic and it still describes page records to roll back.  A journal whose
    header was zeroed (``journal_mode=PERSIST`` commit) or whose record count
    is zero is a committed/stale leftover and is ignored.  ``nRec`` of
    ``0xFFFFFFFF`` (no-sync mode) means the records run to the end of file.
    """

    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return {"status": "absent", "hot": False}
    if size == 0:
        return {"status": "empty", "hot": False}
    with path.open("rb") as handle:
        header = handle.read(_JOURNAL_HEADER_BYTES)
        if len(header) < _JOURNAL_HEADER_BYTES or header[:8] != JOURNAL_MAGIC:
            reason = "zeroed-header" if not any(header) else "no-journal-magic"
            return {"status": "committed-or-invalid", "reason": reason, "hot": False, "size": size}
        sector_size = int.from_bytes(header[20:24], "big")
        page_size = int.from_bytes(header[24:28], "big")
        if sector_size < 32 or sector_size > 65536 or sector_size & (sector_size - 1):
            sector_size = 512
        offset = 0
        for _ in range(_MAX_JOURNAL_HEADER_SCAN):
            if header[:8] != JOURNAL_MAGIC:
                break
            n_rec = int.from_bytes(header[8:12], "big")
            if n_rec == 0xFFFFFFFF:
                if size > offset + sector_size:
                    return {"status": "hot", "reason": "nrec-unsynced-records-present", "hot": True, "size": size}
                break
            if n_rec:
                return {"status": "hot", "reason": "nrec-nonzero", "nrec": n_rec, "hot": True, "size": size}
            # nRec == 0: no records in this segment; a later segment header may
            # start at the next sector boundary.
            offset += sector_size
            if offset + _JOURNAL_HEADER_BYTES > size:
                break
            handle.seek(offset)
            header = handle.read(_JOURNAL_HEADER_BYTES)
        return {
            "status": "committed-or-invalid",
            "reason": "no-page-records",
            "hot": False,
            "size": size,
            "page_size": page_size,
        }


def _fingerprint(path: Path) -> dict[str, object]:
    try:
        before = path.lstat()
    except FileNotFoundError:
        return {"path": str(path), "exists": False}
    if not stat.S_ISREG(before.st_mode):
        raise SqliteSnapshotError(f"SQLite source is not a regular file: {path}")
    digest = compute_sha256(path)
    after = path.lstat()
    keys = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
    if any(getattr(before, key) != getattr(after, key) for key in keys):
        raise SqliteSnapshotError(f"SQLite source changed while fingerprinting: {path}")
    return {
        "path": str(path),
        "exists": True,
        "sha256": digest,
        **{key: getattr(after, key) for key in keys},
    }


def _remove_working_copy(holder: tempfile.TemporaryDirectory) -> None:
    """Delete the private copy; a failure is a warning, never an error about the evidence.

    Windows cannot delete a file SQLite still holds open, which happens when a caller's
    cursor outlives the connection (``close()`` then leaves the handle open until the
    statement is finalized). One collection pass releases unreachable cursors before the
    retry; a copy that still cannot be removed is reported by path and left for the OS.
    """
    try:
        holder.cleanup()
    except OSError:
        gc.collect()
        try:
            holder.cleanup()
        except OSError as exc:
            warnings.warn(f"SQLite working copy could not be removed: {holder.name}: {exc}",
                          RuntimeWarning, stacklevel=3)


@contextmanager
def open_sqlite_snapshot(
    path: Path, *, provenance: dict[str, object] | None = None
) -> Iterator[sqlite3.Connection]:
    paths = {kind: path.with_name(path.name + suffix) for kind, suffix in (
        ("database", ""), ("wal", "-wal"), ("shm", "-shm"), ("journal", "-journal")
    )}
    try:
        try:
            holder = tempfile.TemporaryDirectory(prefix="rapidtriage-sqlite-", dir=collection_index.scratch_for(path))
        except OSError as exc:
            raise SqliteScratchError.of(exc) from exc
        try:
            directory = holder.name
            before = {kind: _fingerprint(source) for kind, source in paths.items()}
            if not before["database"]["exists"]:
                raise SqliteSnapshotError(f"SQLite source database is missing: {path}")
            journal = classify_rollback_journal(paths["journal"])
            if journal["hot"]:
                raise SqliteSnapshotError(
                    f"SQLite hot journal (rollback pending, {journal['reason']}) is unsupported: {paths['journal']}"
                )
            working = Path(directory) / "snapshot.sqlite"
            for kind, destination in (("database", working), ("wal", working.with_name(working.name + "-wal"))):
                if before[kind]["exists"]:
                    _copy_to_scratch(paths[kind], destination)
                    if compute_sha256(destination) != before[kind]["sha256"]:
                        raise SqliteSnapshotError(f"SQLite working copy hash mismatch: {paths[kind]}")
            after = {kind: _fingerprint(source) for kind, source in paths.items()}
            if before != after:
                raise SqliteSnapshotError("SQLite source set changed during snapshot copying")
            if provenance is not None:
                provenance.update({
                    "profile_version": "sqlite-working-snapshot-v1",
                    "source_path": str(path),
                    "files": [dict(row, copied=kind in {"database", "wal"} and bool(row["exists"])) for kind, row in before.items()],
                    "hash_scope": "individual-source-files; database hash excludes WAL",
                    "wal_included": bool(before["wal"]["exists"]),
                    "stability_check": "before-after fingerprints and copy hashes; not atomic live acquisition",
                    "shm_policy": "rebuilt only in private working directory",
                    "journal_status": journal["status"],
                    "journal_reason": journal.get("reason", ""),
                    "journal_policy": "hot only when magic d9d505f920a163d7 and page records present; otherwise ignored, never copied",
                })
                # WHY: MD5/SHA-1/SHA-256 of the database copy (its SHA-256 was checked against the source):
                # rows read from this snapshot cite the same three digests a file row would.
                with working.open("rb") as copied:
                    provenance["database_hashes"] = hash_stream(copied)
            # The working copy is private: with a WAL the copy needs a rebuilt
            # -shm next to it, otherwise ``immutable=1`` keeps SQLite from
            # creating any sidecar at all.
            options = "mode=ro" if before["wal"]["exists"] else "mode=ro&immutable=1"
            connection = sqlite3.connect(f"{working.as_uri()}?{options}", uri=True)
            try:
                connection.row_factory = sqlite3.Row
                connection.execute("PRAGMA query_only=ON")
                yield connection
            finally:
                connection.close()
        finally:
            _remove_working_copy(holder)
    except SqliteScratchError:
        raise
    except collection_index.ScratchSpaceError as exc:
        raise SqliteScratchError.of(exc) from exc
    except OSError as exc:
        raise SqliteSnapshotError(f"SQLite snapshot filesystem failure: {exc}") from exc


def sqlite_snapshot_reference(provenance: object) -> dict[str, object]:
    """Compact, hashable identity of the SQLite file set a row was read from.

    The database hash alone does not cover rows that exist only in the WAL, so
    the citation names every file that was part of the read (database, WAL,
    hot journal) by file name (siblings of the cited database), SHA-256 and
    size under one ``snapshot_id``.
    """
    if not isinstance(provenance, Mapping):
        return {}
    files = [
        {
            "name": Path(str(item.get("path") or "")).name,
            "sha256": str(item.get("sha256") or ""),
            "size": item.get("st_size"),
        }
        for item in provenance.get("files") or []
        if isinstance(item, Mapping) and item.get("exists") and item.get("sha256")
    ]
    if not files:
        return {}
    identity = json.dumps(
        {"files": [(item["name"], item["sha256"], item["size"]) for item in files]},
        ensure_ascii=False,
        sort_keys=True,
        default=str,
        separators=(",", ":"),
    )
    return {
        "snapshot_id": hashlib.sha256(identity.encode("utf-8")).hexdigest(),
        "files": files,
        "wal_included": bool(provenance.get("wal_included")),
        "hash_scope": str(provenance.get("hash_scope") or ""),
    }


def database_hashes(provenance: Mapping[str, object]) -> dict[str, str]:
    """MD5/SHA-1/SHA-256 of the database file the snapshot copied (``{}`` before a snapshot)."""
    copied = provenance.get("database_hashes")
    if isinstance(copied, Mapping) and copied.get("sha256"):
        return {str(name): str(value) for name, value in copied.items()}
    for item in provenance.get("files") or []:  # type: ignore[union-attr]
        if isinstance(item, Mapping) and item.get("exists") and item.get("path") == provenance.get("source_path"):
            return {"sha256": str(item["sha256"])}
    return {}
