from __future__ import annotations

import gc
import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import struct
import tempfile
import warnings
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from typing import BinaryIO

from . import collection_index
from .audit import compute_sha256

# WHY: SQLite stores TEXT bytes unchecked; Python's strict default aborts the whole query on one
# damaged value, so a single bad title would hide every other row. A bad byte reads as U+FFFD.
_decode_text = partial(str, encoding="utf-8", errors="replace")


class SqliteSnapshotError(sqlite3.OperationalError):
    pass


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


def _live_lstat(path: Path) -> os.stat_result:
    # WHY: an evidence path answers stat() from the collection run's cache, which never shows that the file was replaced.
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return path.lstat()


def _fingerprint(path: Path) -> dict[str, object]:
    try:
        before = _live_lstat(path)
    except FileNotFoundError:
        return {"path": str(path), "exists": False}
    if not stat.S_ISREG(before.st_mode):
        raise SqliteSnapshotError(f"SQLite source is not a regular file: {path}")
    digest = compute_sha256(path)
    after = _live_lstat(path)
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


# WHY: without scratch space outside the evidence root, a database set up to this size is read from memory.
_MEMORY_COPY_LIMIT = 64 * 1024 * 1024


def _database_digests(data: BinaryIO) -> dict[str, str]:
    digests = {name: hashlib.new(name, usedforsecurity=name == "sha256") for name in ("md5", "sha1", "sha256")}
    for chunk in iter(lambda: data.read(1024 * 1024), b""):
        for digest in digests.values():
            digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def _wal_checksum(data: bytes, order: str, first: int, second: int) -> tuple[int, int]:
    for low, high in struct.iter_unpack(order + "II", data):
        first = (first + low + second) & 0xFFFFFFFF
        second = (second + high + first) & 0xFFFFFFFF
    return first, second


def _apply_wal(database: bytes, wal: bytes) -> bytes:
    """``database`` with the committed frames of ``wal`` written into it, as a checkpoint would.

    SQLite's WAL format: frames count up to the last commit frame before the first one whose salts or cumulative
    checksum do not match.
    """
    magic, _version, page_size, _sequence = struct.unpack_from(">IIII", wal) if len(wal) >= 32 else (0, 0, 0, 0)
    if magic not in (0x377F0682, 0x377F0683) or page_size < 512 or page_size & (page_size - 1):
        return database
    order = "<" if magic == 0x377F0682 else ">"
    sums = _wal_checksum(wal[:24], order, 0, 0)
    if sums != struct.unpack_from(">II", wal, 24):
        return database
    pending: dict[int, int] = {}
    committed: dict[int, int] = {}
    page_count = 0
    for offset in range(32, len(wal) - 24 - page_size + 1, 24 + page_size):
        page_number, commit_size = struct.unpack_from(">II", wal, offset)
        sums = _wal_checksum(wal[offset : offset + 8], order, *sums)
        sums = _wal_checksum(wal[offset + 24 : offset + 24 + page_size], order, *sums)
        if wal[offset + 8 : offset + 16] != wal[16:24] or sums != struct.unpack_from(">II", wal, offset + 16):
            break
        pending[page_number] = offset + 24
        if commit_size:
            committed.update(pending)
            pending.clear()
            page_count = commit_size
    if not page_count:
        return database
    image = bytearray(database[: page_count * page_size])
    image.extend(bytes(page_count * page_size - len(image)))
    for page_number, start in committed.items():
        if 0 < page_number <= page_count:
            image[(page_number - 1) * page_size : page_number * page_size] = wal[start : start + page_size]
    return bytes(image)


def _memory_copy(paths: Mapping[str, Path], before: Mapping[str, Mapping[str, object]]) -> tuple[bytes, dict[str, str]]:
    """The database image to read from memory, and the digests of the database file it came from."""
    size = sum(int(before[kind].get("st_size") or 0) for kind in ("database", "wal"))
    if size > _MEMORY_COPY_LIMIT or not hasattr(sqlite3.Connection, "deserialize"):
        raise SqliteSnapshotError(
            f"No temporary directory outside the evidence root for the SQLite copy: {paths['database']}"
        )
    data = {kind: paths[kind].read_bytes() if before[kind]["exists"] else b"" for kind in ("database", "wal")}
    for kind, content in data.items():
        if before[kind]["exists"] and hashlib.sha256(content).hexdigest() != before[kind]["sha256"]:
            raise SqliteSnapshotError(f"SQLite working copy hash mismatch: {paths[kind]}")
    digests = _database_digests(io.BytesIO(data["database"]))
    image = _apply_wal(data["database"], data["wal"])
    # WHY: header bytes 18-19 set to 2 mark WAL mode, which SQLite refuses for an in-memory database.
    return image[:18] + b"\x01\x01" + image[20:], digests


@contextmanager
def open_sqlite_snapshot(
    path: Path, *, provenance: dict[str, object] | None = None
) -> Iterator[sqlite3.Connection]:
    paths = {kind: path.with_name(path.name + suffix) for kind, suffix in (
        ("database", ""), ("wal", "-wal"), ("shm", "-shm"), ("journal", "-journal")
    )}
    try:
        # WHY: live triage of C:\Users finds TEMP inside the evidence root; a copy there changes the evidence tree.
        scratch = collection_index.snapshot_scratch_directory(path)
        holder = tempfile.TemporaryDirectory(prefix="rapidtriage-sqlite-", dir=scratch) if scratch is not None else None
        try:
            before = {kind: _fingerprint(source) for kind, source in paths.items()}
            if not before["database"]["exists"]:
                raise SqliteSnapshotError(f"SQLite source database is missing: {path}")
            journal = classify_rollback_journal(paths["journal"])
            if journal["hot"]:
                raise SqliteSnapshotError(
                    f"SQLite hot journal (rollback pending, {journal['reason']}) is unsupported: {paths['journal']}"
                )
            image = b""
            digests: dict[str, str] = {}
            if holder is None:
                image, digests = _memory_copy(paths, before)
            else:
                working = Path(holder.name) / "snapshot.sqlite"
                for kind, destination in (("database", working), ("wal", working.with_name(working.name + "-wal"))):
                    if before[kind]["exists"]:
                        shutil.copyfile(paths[kind], destination)
                        if kind == "database" and provenance is not None:
                            with destination.open("rb") as copied:
                                digests = _database_digests(copied)
                            copied_sha256 = digests["sha256"]
                        else:
                            copied_sha256 = compute_sha256(destination)
                        if copied_sha256 != before[kind]["sha256"]:
                            raise SqliteSnapshotError(f"SQLite working copy hash mismatch: {paths[kind]}")
            after = {kind: _fingerprint(source) for kind, source in paths.items()}
            if before != after:
                raise SqliteSnapshotError("SQLite source set changed during snapshot copying")
            if provenance is not None:
                provenance.update({
                    "profile_version": "sqlite-working-snapshot-v1",
                    "source_path": str(path),
                    "files": [dict(row, copied=kind in {"database", "wal"} and bool(row["exists"])) for kind, row in before.items()],
                    "database_hashes": digests,
                    "hash_scope": "individual-source-files; database hash excludes WAL",
                    "wal_included": bool(before["wal"]["exists"]),
                    "stability_check": "before-after fingerprints and copy hashes; not atomic live acquisition",
                    "shm_policy": "rebuilt only in private working directory",
                    "journal_status": journal["status"],
                    "journal_reason": journal.get("reason", ""),
                    "journal_policy": "hot only when magic d9d505f920a163d7 and page records present; otherwise ignored, never copied",
                    **({"working_copy": "memory (no scratch directory outside the evidence root)"} if holder is None else {}),
                })
            if holder is None:
                connection = sqlite3.connect(":memory:")
            else:
                # The working copy is private: with a WAL the copy needs a rebuilt
                # -shm next to it, otherwise ``immutable=1`` keeps SQLite from
                # creating any sidecar at all.
                options = "mode=ro" if before["wal"]["exists"] else "mode=ro&immutable=1"
                connection = sqlite3.connect(f"{working.as_uri()}?{options}", uri=True)
            try:
                if holder is None:
                    connection.deserialize(image)
                connection.row_factory = sqlite3.Row
                connection.text_factory = _decode_text
                connection.execute("PRAGMA query_only=ON")
                yield connection
            finally:
                connection.close()
        finally:
            if holder is not None:
                _remove_working_copy(holder)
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
