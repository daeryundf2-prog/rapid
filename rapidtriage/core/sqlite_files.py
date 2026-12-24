"""SQLite database files as files: read-only URIs, consistent one-file copies and content digests."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import uuid
from contextlib import closing
from pathlib import Path

SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
CONTENT_DIGEST_ALGORITHM = "rapidtriage-sqlite-content-sha256-v1"
READ_TIMEOUT_SECONDS = 30.0


def sqlite_file_uri(path: Path | str, options: str = "mode=ro") -> str:
    """URI of a database file, with ``#``, ``%`` and ``?`` in folder names escaped.

    ``Path.as_uri()`` puts a UNC server in the authority part, which SQLite refuses;
    the share is written as a path (``file:////server/share/...``) instead.
    """
    uri = Path(os.path.abspath(path)).as_uri()
    if not uri.startswith("file:///"):
        uri = "file:////" + uri.removeprefix("file://")
    return f"{uri}?{options}"


def sidecar(path: Path, suffix: str) -> Path:
    return path.with_name(path.name + suffix)


def open_read_only(path: Path) -> sqlite3.Connection:
    """Read-only connection that also sees the committed content of a live ``-wal``.

    A WAL-mode database on read-only media cannot create its ``-shm``; with no ``-wal``
    content beside it the main file is complete, so it is opened as immutable.
    """
    connection = sqlite3.connect(sqlite_file_uri(path), uri=True, timeout=READ_TIMEOUT_SECONDS)
    try:
        connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
        return connection
    except sqlite3.OperationalError as exc:
        connection.close()
        wal = sidecar(path, "-wal")
        unopened = "unable to open" in str(exc) or "readonly" in str(exc)
        if not path.is_file() or not unopened or (wal.exists() and wal.stat().st_size):
            raise
    except BaseException:
        connection.close()
        raise
    return sqlite3.connect(sqlite_file_uri(path, "mode=ro&immutable=1"), uri=True)


def content_digest(connection: sqlite3.Connection) -> str:
    """SHA-256 over the schema and every stored row (FTS index storage included), page layout excluded.

    Rows are read in key order (``NOT INDEXED``), so the digest does not depend on the query planner.
    """
    digest = hashlib.sha256()
    previous = connection.row_factory, connection.text_factory
    connection.row_factory = None
    connection.text_factory = lambda raw: raw.decode("utf-8", "surrogateescape")
    try:
        objects = connection.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
        ).fetchall()
        for item in objects:
            digest.update(ascii(item).encode("ascii") + b"\n")
        for kind, name, _, sql in objects:
            if kind != "table" or str(sql or "").upper().startswith("CREATE VIRTUAL TABLE"):
                continue
            quoted = str(name).replace('"', '""')
            digest.update(ascii(name).encode("ascii") + b"\n")
            for row in connection.execute(f'SELECT * FROM "{quoted}" NOT INDEXED'):
                digest.update(ascii(row).encode("ascii") + b"\n")
    finally:
        connection.row_factory, connection.text_factory = previous
    return digest.hexdigest()


def integrity_problem(connection: sqlite3.Connection) -> str | None:
    """First finding of ``PRAGMA integrity_check``, or ``None`` for a sound database."""
    try:
        first = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
    except sqlite3.DatabaseError as exc:
        return str(exc)
    return None if first == "ok" else first


def copy_database(source: Path, destination: Path) -> None:
    """Write ``source`` with every committed change (its ``-wal`` included) to the single file ``destination``.

    SQLite's online backup copies one read snapshot, also while another process writes. The
    copy uses a rollback journal, so it needs no ``-wal``/``-shm`` of its own, and it appears
    under its final name only when complete. Accounts that cannot read ``source`` cannot read the
    copy either (POSIX file mode).
    """
    partial = destination.with_name(f".{destination.name}.{uuid.uuid4().hex[:8]}.part")
    try:
        os.close(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IMODE(source.stat().st_mode) | 0o600))
        with closing(open_read_only(source)) as reader, closing(sqlite3.connect(partial)) as writer:
            reader.backup(writer)
            writer.execute("PRAGMA journal_mode = DELETE").fetchone()
        os.replace(partial, destination)
    finally:
        partial.unlink(missing_ok=True)
        for suffix in SIDECAR_SUFFIXES:
            sidecar(partial, suffix).unlink(missing_ok=True)
