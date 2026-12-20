"""Who may write a case JSON when, and how a case JSON write that commits with a case DB transaction recovers.

Every writer of a case JSON (the CLI ``case`` command, the console's bookmark and bulk report routes)
holds :func:`locked_case_json`: an exclusive lock shared across processes.

A bulk report write changes the case JSON and the case DB together, and the two cannot commit as
one. The write therefore runs as a small two-phase commit:

1. inside the DB transaction, :func:`record_case_json_commit` stores a commit token;
2. :func:`begin_case_json_write` saves, next to the case JSON, a pending record naming that token,
   the DB, and the case JSON and audit receipt as they were;
3. the case JSON and its audit receipt are replaced (atomically), then the DB transaction commits;
4. :func:`end_case_json_write` removes the pending record.

A pending record still on disk means the writer failed or the process died between 2 and 4.
:func:`settle_pending_case_json_write` (run by the lock, so before any later write or read) then asks
the DB: token committed → the new files stand; not committed → the saved files are put back. Either
way the case JSON and the DB agree again.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path

from .atomic_files import atomic_write_json, atomic_write_text, fsync_folder
from .file_lock import exclusive_file_lock

LOGGER = logging.getLogger(__name__)

# WHY: a bulk report write holds the lock for seconds at 50,000 verdict marks; a waiter gives up well after that.
CASE_JSON_LOCK_TIMEOUT_SECONDS = 60.0
CASE_JSON_COMMIT_TABLE = "case_json_commit"
_COMMIT_TABLE_SQL = (
    f"CREATE TABLE IF NOT EXISTS {CASE_JSON_COMMIT_TABLE} (token TEXT PRIMARY KEY, committed_at TEXT NOT NULL) "
    "WITHOUT ROWID"
)
_PENDING_VERSION = 1

_held = threading.local()


class CaseJsonRecoveryError(OSError):
    """A pending case JSON write could not be settled (the DB or the files could not be read or written)."""


def case_json_lock_path(case_path: Path) -> Path:
    return case_path.with_name(f"{case_path.name}.lock")


def pending_case_json_write_path(case_path: Path) -> Path:
    return case_path.with_name(f"{case_path.name}.pending.json")


@contextmanager
def locked_case_json(case_path: Path, *, timeout: float = CASE_JSON_LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Hold ``case_path``'s write lock (all processes); a pending write a crash left is settled first.

    Re-entrant within one thread (a writer that reads the case JSON again under its own lock).
    """
    case_path = case_path.expanduser().resolve()
    key = str(case_path)
    held: set[str] = _held.__dict__.setdefault("paths", set())
    if key in held:
        yield
        return
    with exclusive_file_lock(case_json_lock_path(case_path), timeout=timeout):
        held.add(key)
        try:
            settle_pending_case_json_write(case_path)
            yield
        finally:
            held.discard(key)


def settle_if_pending(case_path: Path) -> None:
    """For readers: settle a pending write first, so a read never sees a change its DB did not commit."""
    if pending_case_json_write_path(case_path).exists():
        with locked_case_json(case_path):
            pass


def ensure_case_json_commit_table(connection: sqlite3.Connection) -> None:
    connection.execute(_COMMIT_TABLE_SQL)


def record_case_json_commit(connection: sqlite3.Connection, token: str, committed_at: str) -> None:
    """Inside the DB transaction: this transaction commits the case JSON write named ``token``."""
    connection.execute(
        f"INSERT INTO {CASE_JSON_COMMIT_TABLE} (token, committed_at) VALUES (?, ?)", (token, committed_at)
    )


def case_json_commit_recorded(database: Path, token: str) -> bool:
    """Whether ``database`` committed ``token``. No DB, or a DB without the table, committed nothing."""
    if not database.is_file():
        return False
    with closing(sqlite3.connect(database, timeout=CASE_JSON_LOCK_TIMEOUT_SECONDS)) as connection:
        try:
            row = connection.execute(
                f"SELECT 1 FROM {CASE_JSON_COMMIT_TABLE} WHERE token = ?", (token,)
            ).fetchone()
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc):
                return False
            raise
    return row is not None


def _read_text_or_none(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None


def begin_case_json_write(case_path: Path, *, database: Path, token: str, files: tuple[Path, ...]) -> None:
    """Save, before replacing ``files`` (the case JSON first), each as it is now and the commit ``token``."""
    atomic_write_json(
        pending_case_json_write_path(case_path),
        {
            "version": _PENDING_VERSION,
            "database": str(database),
            "token": token,
            "files": [{"path": str(path), "text": _read_text_or_none(path)} for path in files],
        },
    )


def end_case_json_write(case_path: Path) -> None:
    """After the DB committed: the pending record is no longer needed (a failure here is settled later)."""
    try:
        pending_case_json_write_path(case_path).unlink(missing_ok=True)
        fsync_folder(case_path.parent)
    except OSError as exc:
        LOGGER.warning("pending case JSON record not removed for %s (settled on next access): %s", case_path, exc)


def _restore(files: object) -> None:
    for item in files if isinstance(files, list) else []:
        if not isinstance(item, Mapping) or not isinstance(item.get("path"), str):
            continue
        path = Path(item["path"])
        text = item.get("text")
        if isinstance(text, str):
            atomic_write_text(path, text)
        else:
            path.unlink(missing_ok=True)


def settle_pending_case_json_write(case_path: Path) -> str | None:
    """Settle the pending write of ``case_path`` (caller holds its lock): ``"kept"``, ``"restored"`` or ``None``.

    :class:`CaseJsonRecoveryError` when it cannot be settled; the pending record then stays for the next try.
    """
    pending = pending_case_json_write_path(case_path)
    try:
        record = json.loads(pending.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise CaseJsonRecoveryError(f"pending case JSON write record unreadable ({pending}): {exc}") from exc
    if not isinstance(record, Mapping) or record.get("version") != _PENDING_VERSION:
        raise CaseJsonRecoveryError(f"pending case JSON write record has an unknown format ({pending})")
    try:
        committed = case_json_commit_recorded(Path(str(record.get("database") or "")), str(record.get("token") or ""))
        if not committed:
            _restore(record.get("files"))
        pending.unlink()
        fsync_folder(case_path.parent)
    except (OSError, sqlite3.Error) as exc:
        raise CaseJsonRecoveryError(f"pending case JSON write not settled ({pending}): {exc}") from exc
    outcome = "kept" if committed else "restored"
    LOGGER.warning("settled a pending case JSON write of %s: %s", case_path, outcome)
    return outcome
