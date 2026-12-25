from __future__ import annotations

import gc
import hashlib
import json
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import warnings
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from . import collection_index
from .audit import compute_sha256
from .hash_cache import hash_stream
from .sqlite_journal import JOURNAL_MAGIC, JournalOutcome, read_with_journal
from .sqlite_salvage import (
    DamageSink,
    current_damage_sink,
    find_damage,
    lost_row_pages,
    readable_copy,
)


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
        """``source_snapshot`` naming every file that was read when a WAL or a journal was one of them, else empty."""
        return {"source_snapshot": self.wal_reference} if self.wal_reference else {}


_state = threading.local()


@contextmanager
def opened_database_sink(sink: Callable[[Path], None]) -> Iterator[None]:
    """Give ``sink`` the path of every database this thread opens with :func:`open_sqlite_snapshot`."""
    previous = getattr(_state, "opened", None)
    _state.opened = sink
    try:
        yield
    finally:
        _state.opened = previous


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


def _decode_text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


_MIN_VALUE_BYTES = 1_000_000
_MAX_VALUE_BYTES = 1_000_000_000


def _open_copy(working: Path, options: str, *, recursive_views: bool) -> sqlite3.Connection:
    connection = sqlite3.connect(f"{working.as_uri()}?{options}", uri=True)
    try:
        if sys.version_info >= (3, 11):
            # WHY: a value stored in the evidence is never larger than its file; an expression in the schema can make one
            # of a gigabyte from a few bytes. Four times leaves room for hex() and joined text.
            stored = sum(path.stat().st_size for path in (working, working.with_name(working.name + "-wal")) if path.exists())
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, min(max(4 * stored, _MIN_VALUE_BYTES), _MAX_VALUE_BYTES))
        connection.row_factory = sqlite3.Row
        # WHY: SQLite stores text without checking its encoding; one undecodable value ended the read of every other row.
        connection.text_factory = _decode_text
        connection.execute("PRAGMA query_only=ON")
        if not recursive_views:
            # WHY: collectors read plain tables of the evidence; none of their queries is recursive.
            connection.set_authorizer(_refuse_recursion)
    except BaseException:
        connection.close()
        raise
    return connection


def _without_damage(
    connection: sqlite3.Connection,
    source: Path,
    working: Path,
    options: str,
    provenance: dict[str, object],
    *,
    recursive_views: bool,
) -> sqlite3.Connection:
    """``connection``, or one to a copy of the readable rows when the database has damaged pages.

    Only for a collection that reports the damage: without a damage sink nothing would say that rows are missing."""
    sink = current_damage_sink()
    if sink is None:
        return connection
    damage = find_damage(connection)
    if damage.unused_pages:
        _report_lost_pages(connection, source, working, damage.unused_pages, sink)
    if not damage:
        return connection
    readable = working.with_name("readable.sqlite")
    try:
        notes = readable_copy(working, options, readable)
        copy = _open_copy(readable, "mode=ro&immutable=1", recursive_views=recursive_views)
    except (sqlite3.Error, OSError) as exc:
        sink(
            source,
            f"SQLite DB가 손상됐는데 읽히는 행만 따로 모으지 못했습니다({type(exc).__name__}: {exc}). 손상된 곳에서 읽기가 멈춰 "
            "그 뒤의 기록이 빠졌을 수 있습니다. 원본을 다시 확보할 수 있는지 확인하세요.",
        )
        return connection
    connection.close()
    provenance["damaged_pages"] = notes or ["표의 행은 모두 읽음. 색인에서만 손상이 확인됨"]
    if notes:
        sink(
            source,
            f"SQLite DB가 일부 손상됐습니다. {' '.join(notes)} 손상된 부분에 있던 기록은 확인하지 못했습니다. "
            "원본을 다시 확보할 수 있는지 확인하세요.",
        )
    return copy


def _report_lost_pages(
    connection: sqlite3.Connection, source: Path, working: Path, pages: list[int], sink: DamageSink
) -> None:
    page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
    if found := lost_row_pages(working, pages, page_size):
        sink(
            source,
            f"SQLite DB에 어느 표에도 속하지 않는 쪽 {found:,}개가 있고 그 안에 행이 있습니다. 지워진 행이거나, 손상으로 표에서 "
            "떨어져 나간 행일 수 있습니다. 이 행들은 결과에 없습니다. SQLite 복구 도구로 원본을 확인하세요.",
        )


class _ComputedColumns:
    """Virtual generated columns of a collected database: read as NULL, and reported when a query asks for one."""

    def __init__(self, connection: sqlite3.Connection, *, recursive_views: bool) -> None:
        self._recursive_views = recursive_views
        self.asked: set[str] = set()
        try:
            # WHY: SQLite schema format: hidden 2 is a virtual generated column. Its value is not stored in the evidence
            # but computed per row, so an 8 KB file could fill the memory and the disk of the analysis PC.
            self.names = {
                (table, column)
                for table, column in connection.execute(
                    "SELECT m.name, c.name FROM sqlite_master AS m, pragma_table_xinfo(m.name) AS c "
                    "WHERE m.type = 'table' AND c.hidden = 2"
                )
            }
        except sqlite3.DatabaseError:
            self.names = set()

    def leave_out_of(self, connection: sqlite3.Connection) -> None:
        if self.names:
            connection.set_authorizer(self._authorize)

    def _authorize(self, action: int, *details: str | None) -> int:
        if action == sqlite3.SQLITE_READ and (details[0], details[1]) in self.names:
            self.asked.add(f"{details[0]}.{details[1]}")
            return sqlite3.SQLITE_IGNORE
        return sqlite3.SQLITE_OK if self._recursive_views else _refuse_recursion(action)

    def report(self, source: Path, sink: DamageSink) -> None:
        if self.asked:
            sink(
                source,
                f"SQLite DB의 계산 열 {len(self.asked):,}개({', '.join(sorted(self.asked)[:10])})는 읽지 않아 빈 값으로 두었습니다. "
                "파일에 저장된 값이 아니라 읽을 때 식으로 만드는 값입니다. 식은 원본 DB의 표 정의에서 확인하세요.",
            )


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
            outcome: JournalOutcome | None = None
            if journal["hot"]:
                outcome = read_with_journal(
                    working, paths["journal"], wal_present=bool(before["wal"]["exists"] and before["wal"]["st_size"]),
                    open_copy=lambda copy, options: _open_copy(copy, options, recursive_views=False),
                )
                working = outcome.database
                after["journal"] = _fingerprint(paths["journal"])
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
                "journal_policy": "hot only when magic d9d505f920a163d7 and page records present; tried on a private copy, kept when sound",
            })
            if outcome is not None:
                provenance["journal_outcome"] = outcome.state
                provenance["journal_note_ko"] = outcome.note_ko
            if database_copy is not None:
                database_copy.path = working
                database_copy.size = int(before["database"]["st_size"])
                database_copy.hashes = hashes
                wal_read = before["wal"]["exists"] and before["wal"]["st_size"]
                database_copy.wal_reference = sqlite_snapshot_reference(provenance) if wal_read or outcome is not None else {}
            # The working copy is private: with a WAL the copy needs a rebuilt
            # -shm next to it, otherwise ``immutable=1`` keeps SQLite from
            # creating any sidecar at all.
            options = "mode=ro" if before["wal"]["exists"] else "mode=ro&immutable=1"
            connection = _open_copy(working, options, recursive_views=recursive_views)
            sink = current_damage_sink()
            if sink is not None and outcome is not None and outcome.note_ko:
                sink(path, outcome.note_ko)
            computed = _ComputedColumns(connection, recursive_views=recursive_views) if sink is not None else None
            try:
                connection = _without_damage(connection, path, working, options, provenance, recursive_views=recursive_views)
                if computed is not None:
                    computed.leave_out_of(connection)
                if (opened := getattr(_state, "opened", None)) is not None:
                    opened(path)
                yield connection
            finally:
                connection.close()
                if sink is not None and computed is not None:
                    computed.report(path, sink)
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
        **({"rollback_journal": provenance["journal_outcome"]} if provenance.get("journal_outcome") else {}),
        "hash_scope": str(provenance.get("hash_scope") or ""),
    }
