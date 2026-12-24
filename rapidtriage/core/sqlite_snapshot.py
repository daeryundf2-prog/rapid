from __future__ import annotations

import gc
import hashlib
import json
import shutil
import sqlite3
import stat
import tempfile
import warnings
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

from . import collection_index
from .audit import compute_sha256
from .hash_cache import hash_stream
from .sqlite_files import sqlite_file_uri

# WHY: SQLite stores TEXT bytes unchecked and Python decodes them strictly; one damaged value would end the query and
# hide every other evidence row. A bad byte reads as U+FFFD.
_decode_text = partial(str, encoding="utf-8", errors="replace")


class SqliteSnapshotError(sqlite3.OperationalError):
    pass


class SqliteSourceChangedError(SqliteSnapshotError):
    """The database was rewritten or replaced while it was copied."""

    # WHY: evidence claim: a failed read (SQLITE_IOERR), not a damaged file, which an error without a code counts as.
    sqlite_errorcode = 10


@dataclass
class DatabaseCopy:
    """The private database copy that a snapshot's rows are read from.

    Pass one to :func:`open_sqlite_snapshot` to cite the bytes that were read: ``hashes`` (MD5, SHA-1,
    SHA-256) cover exactly the copied database file, not a separate read of the evidence. Everything is
    empty until the snapshot opens; ``path`` exists only while it is open.
    """

    path: Path | None = None
    size: int = 0
    hashes: dict[str, str] = field(default_factory=dict)
    wal_reference: dict[str, object] = field(default_factory=dict)

    def citation(self) -> dict[str, object]:
        """``source_snapshot`` naming database and WAL when a WAL was read (the database hash excludes it), else empty."""
        return {"source_snapshot": self.wal_reference} if self.wal_reference else {}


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
        raise SqliteSourceChangedError(f"SQLite source changed while fingerprinting: {path}")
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


def _scratch(path: Path) -> Path | None:
    """Where the private copy goes; ``None`` (platform default) only for a caller that declared no evidence root."""
    scratch = collection_index.snapshot_scratch_directory(path)
    if scratch is None and collection_index.evidence_root_declared():
        raise SqliteSnapshotError(
            "증거 폴더 밖에 SQLite 임시 사본을 둘 곳이 없습니다. TEMP를 증거 폴더 밖으로 지정하고 다시 실행하십시오"
        )
    return scratch


def _refuse_recursion(action: int, *_details: str | None) -> int:
    return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_RECURSIVE else sqlite3.SQLITE_OK


@contextmanager
def open_sqlite_snapshot(
    path: Path,
    *,
    provenance: dict[str, object] | None = None,
    database_copy: DatabaseCopy | None = None,
    recursive_views: bool = False,
) -> Iterator[sqlite3.Connection]:
    """A read-only connection to a private copy of the database and its WAL.

    ``provenance`` receives the identity of the copied file set, ``database_copy`` the digests of the copied
    database bytes for the rows to cite. The copy never lands in the evidence root of the current
    collection. ``recursive_views`` is for callers that stop a query at a time budget.
    """
    paths = {kind: path.with_name(path.name + suffix) for kind, suffix in (
        ("database", ""), ("wal", "-wal"), ("shm", "-shm"), ("journal", "-journal")
    )}
    try:
        holder = tempfile.TemporaryDirectory(prefix="rapidtriage-sqlite-", dir=_scratch(path))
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
            hashes: dict[str, str] = {}
            for kind, destination in (("database", working), ("wal", working.with_name(working.name + "-wal"))):
                if before[kind]["exists"]:
                    shutil.copyfile(paths[kind], destination)
                    if kind == "database" and database_copy is not None:
                        with destination.open("rb") as copied:
                            hashes = hash_stream(copied)
                        digest = hashes["sha256"]
                    else:
                        digest = compute_sha256(destination)
                    if digest != before[kind]["sha256"]:
                        raise SqliteSourceChangedError(f"SQLite working copy hash mismatch: {paths[kind]}")
            after = {kind: _fingerprint(source) for kind, source in paths.items()}
            if before != after:
                raise SqliteSourceChangedError("SQLite source set changed during snapshot copying")
            if provenance is None:
                provenance = {}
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
            if database_copy is not None:
                database_copy.path = working
                database_copy.size = int(before["database"]["st_size"])
                database_copy.hashes = hashes
                wal_read = before["wal"]["exists"] and before["wal"]["st_size"]
                database_copy.wal_reference = sqlite_snapshot_reference(provenance) if wal_read else {}
            # The working copy is private: with a WAL the copy needs a rebuilt
            # -shm next to it, otherwise ``immutable=1`` keeps SQLite from
            # creating any sidecar at all.
            options = "mode=ro" if before["wal"]["exists"] else "mode=ro&immutable=1"
            connection = sqlite3.connect(sqlite_file_uri(working, options), uri=True)
            try:
                connection.row_factory = sqlite3.Row
                connection.text_factory = _decode_text
                connection.execute("PRAGMA query_only=ON")
                if not recursive_views:
                    # WHY: collectors read plain tables of the evidence; none of their queries is recursive.
                    connection.set_authorizer(_refuse_recursion)
                yield connection
            finally:
                connection.close()
        finally:
            _remove_working_copy(holder)
    except collection_index.ChangedDuringCollectionError as exc:
        raise SqliteSourceChangedError(f"SQLite source changed during collection: {path}") from exc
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
        "snapshot_id": hashlib.sha256(identity.encode("utf-8", "backslashreplace")).hexdigest(),
        "files": files,
        "wal_included": bool(provenance.get("wal_included")),
        "hash_scope": str(provenance.get("hash_scope") or ""),
    }


class TolerantConnection:
    """``execute`` of an evidence database in which one damaged page does not hide the other rows."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self.errors: list[sqlite3.DatabaseError] = []

    def execute(self, sql: str, parameters: Sequence[object] = ()) -> ReadRows:
        try:
            return ReadRows(self._connection.execute(sql, parameters), self.errors.append)
        except sqlite3.DatabaseError as exc:
            self.errors.append(exc)
            return ReadRows(None, self.errors.append)


class ReadRows:
    """The rows of one statement up to the first database error, which is noted instead of raised."""

    def __init__(self, cursor: sqlite3.Cursor | None, note: Callable[[sqlite3.DatabaseError], None]) -> None:
        self._cursor = cursor
        self._note = note

    def __iter__(self) -> Iterator[sqlite3.Row]:
        while (row := self.fetchone()) is not None:
            yield row

    def fetchone(self) -> sqlite3.Row | None:
        if self._cursor is None:
            return None
        try:
            return self._cursor.fetchone()
        except sqlite3.DatabaseError as exc:
            self._cursor = None
            self._note(exc)
            return None

    def fetchall(self) -> list[sqlite3.Row]:
        return list(self)
