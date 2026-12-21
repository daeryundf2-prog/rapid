"""Who may write a case JSON when, and how a case JSON write that commits with a case DB transaction recovers.

Every writer of a case JSON (the CLI ``case`` command, the console's bookmark and bulk report routes)
holds :func:`locked_case_json`: an exclusive lock shared across processes. Readers never take it
(:func:`read_committed_case_json`).

A bulk report write changes the case JSON and the case DB together, and the two cannot commit as
one. The write therefore runs as a small two-phase commit:

1. inside the DB transaction, :func:`record_case_json_commit` stores a commit token;
2. :func:`save_case_json_pending_commit` saves, next to the case JSON, a pending record naming that
   token, the DB (by file name, next to the case JSON), the case JSON and its audit receipt as they
   were, and the SHA-256 of the case JSON about to be written; then it replaces the case JSON;
3. the audit receipt is replaced, then the DB transaction commits;
4. :func:`end_case_json_write` removes the pending record.

A pending record still on disk means the writer failed or the process died between 2 and 4. The
next writer (:func:`locked_case_json`) settles it with :func:`settle_pending_case_json_write`: token
committed → the new files stand; not committed → the saved files are put back. A reader in the
meantime gets the committed text without writing anything.

WHY the record is not trusted: a run folder can come from elsewhere (an imported or copied case), so
its pending record is input, not our own state. The record names no path: the files put back are
always this case JSON and its audit receipt, the DB is a plain file name in the same folder (so a
moved case folder still finds it). A record is used only when its digest matches its contents, it
names this case JSON, and the case JSON on disk is the one it saved or the one it wrote; a symbolic
link (or, on Windows, any reparse point) in place of the case JSON, its audit receipt, the DB or the
record is refused. A refused record is renamed aside (``<case JSON>.pending.rejected-<time>-<id>.json``),
never acted on.

The case JSON is written and hashed as the same bytes (UTF-8, ``\\n`` line endings, no newline
translation on any platform), so the SHA-256 a pending record holds matches the file on Windows too.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import re
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path

from .atomic_files import atomic_write_bytes, atomic_write_json, fsync_folder
from .audit import audit_path_for
from .file_lock import exclusive_file_lock
from .json_safe import json_default

LOGGER = logging.getLogger(__name__)

# WHY: a bulk report write holds the lock for seconds at 50,000 verdict marks; a waiting writer gives up well after that.
CASE_JSON_LOCK_TIMEOUT_SECONDS = 60.0
CASE_JSON_COMMIT_TABLE = "case_json_commit"
_COMMIT_TABLE_SQL = (
    f"CREATE TABLE IF NOT EXISTS {CASE_JSON_COMMIT_TABLE} (token TEXT PRIMARY KEY, committed_at TEXT NOT NULL) "
    "WITHOUT ROWID"
)
# WHY: the version-1 record format (round 14) named absolute paths to restore; such a record is refused, never followed.
_PENDING_VERSION = 2
_TOKEN = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
# WHY: a reader that sees the case JSON (its bookmark verdicts) or its pending record replaced while it reads starts over; a writer
# replaces each at most a few times per write, so a few attempts (about a second) always find a quiet moment.
READ_ATTEMPTS = 50
READ_RETRY_SECONDS = 0.02

_held = threading.local()


class CaseJsonRecoveryError(OSError):
    """A pending case JSON write could not be settled (the DB or the files could not be read or written)."""


class CaseJsonLinkError(OSError):
    """The case JSON is a symbolic link (or, on Windows, a reparse point); it is never read or written through."""


class _UntrustedRecord(Exception):
    """A pending record that does not belong to this case JSON (the reason is the message)."""


def case_json_path(path: Path) -> Path:
    """``path`` with its folder resolved and its own name kept: a link named like the case JSON is not followed."""
    path = path.expanduser()
    return path.parent.resolve() / path.name


def case_json_lock_path(case_path: Path) -> Path:
    return case_path.with_name(f"{case_path.name}.lock")


def pending_case_json_write_path(case_path: Path) -> Path:
    return case_path.with_name(f"{case_path.name}.pending.json")


def dump_case_json(payload: Mapping[str, object]) -> str:
    """The case JSON text every writer saves (indented, non-ASCII kept, final newline)."""
    return json.dumps(payload, ensure_ascii=False, indent=2, default=json_default) + "\n"


# WHY: FILE_ATTRIBUTE_REPARSE_POINT, the Windows attribute bit of a junction or symbolic link (Win32 file attribute specification).
_REPARSE_POINT = 0x400


class _Replaced(OSError):
    """The file was replaced between its lstat and its open (a writer's atomic replace)."""


def _is_link(status: os.stat_result) -> bool:
    # WHY: O_NOFOLLOW is 0 on Windows, so a symbolic link or junction (a reparse point) standing in for the case JSON evidence file or
    # its pending record must be recognised from its own lstat; open() would follow it out of the case folder.
    return stat.S_ISLNK(status.st_mode) or bool(getattr(status, "st_file_attributes", 0) & _REPARSE_POINT)


def _open_unlinked(path: Path) -> tuple[int, os.stat_result]:
    """A read-only descriptor of the file ``path`` itself and its lstat.

    ``FileNotFoundError`` when nothing is there; :class:`CaseJsonLinkError` at once when a link or
    reparse point is (a dangling one too); :class:`_Replaced` when another file took the name
    between the lstat and the open.
    """
    status = os.lstat(path)
    if _is_link(status):
        raise CaseJsonLinkError(f"{path.name} is a symbolic link or reparse point and is not followed: {path}")
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    except FileNotFoundError as exc:
        raise _Replaced(str(exc)) from exc
    except OSError as exc:
        if os.path.islink(path):
            raise CaseJsonLinkError(f"{path.name} is a symbolic link and is not followed: {path}") from exc
        raise
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (status.st_dev, status.st_ino):
        os.close(descriptor)
        raise _Replaced(f"{path} was replaced while it was opened")
    return descriptor, status


def refuse_linked_case_json(case_path: Path) -> None:
    """:class:`CaseJsonLinkError` when ``case_path`` is a symbolic link or reparse point (a write would land outside the case folder)."""
    try:
        status = os.lstat(case_path)
    except FileNotFoundError:
        return
    if _is_link(status):
        raise CaseJsonLinkError(f"case JSON is a symbolic link and is not written through: {case_path}")


def _held_paths() -> set[str]:
    return _held.__dict__.setdefault("paths", set())


@contextmanager
def locked_case_json(case_path: Path, *, timeout: float = CASE_JSON_LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Hold ``case_path``'s write lock (all processes); a pending write a crash left is settled first.

    Re-entrant within one thread (a writer that reads the case JSON again under its own lock).
    :class:`CaseJsonLinkError` when the case JSON is a symbolic link.
    """
    case_path = case_json_path(case_path)
    key = str(case_path)
    held = _held_paths()
    if key in held:
        yield
        return
    refuse_linked_case_json(case_path)
    with exclusive_file_lock(case_json_lock_path(case_path), timeout=timeout):
        held.add(key)
        try:
            settle_pending_case_json_write(case_path)
            yield
        finally:
            held.discard(key)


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
    """The file's exact bytes as text (no newline translation: ``\\r\\n`` stays), ``None`` when missing."""
    try:
        return path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        return None


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _record_digest(body: Mapping[str, object]) -> str:
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return _sha256_text(canonical)


def save_case_json_pending_commit(
    case_path: Path, payload: Mapping[str, object], *, database: Path, token: str
) -> None:
    """Steps 2 of the module docstring: save the pending record, then replace the case JSON with ``payload``.

    The caller holds the lock. ``database`` must sit in the case JSON's folder (it is recorded by
    file name only); ``ValueError`` otherwise.
    """
    case_path = case_json_path(case_path)
    refuse_linked_case_json(case_path)
    database = database.expanduser()
    if database.parent.resolve() != case_path.parent or database.is_symlink():
        raise ValueError(f"the case DB of a two-step case JSON write must be a file next to the case JSON: {database}")
    if not _TOKEN.fullmatch(token):
        raise ValueError("commit token must be 32 lowercase hex digits")
    text = dump_case_json(payload)
    body: dict[str, object] = {
        "version": _PENDING_VERSION,
        "case_json": case_path.name,
        "database": database.name,
        "token": token,
        "written_sha256": _sha256_text(text),
        "previous": {
            "case_json": _read_text_or_none(case_path),
            "audit": _read_text_or_none(audit_path_for(case_path)),
        },
    }
    atomic_write_json(pending_case_json_write_path(case_path), {**body, "digest": _record_digest(body)})
    atomic_write_bytes(case_path, text.encode("utf-8"))


def end_case_json_write(case_path: Path) -> None:
    """After the DB committed: the pending record is no longer needed (a failure here is settled later)."""
    case_path = case_json_path(case_path)
    try:
        pending_case_json_write_path(case_path).unlink(missing_ok=True)
        fsync_folder(case_path.parent)
    except OSError as exc:
        LOGGER.warning("pending case JSON record not removed for %s (settled on next write): %s", case_path, exc)


def _plain_file_name(value: object) -> bool:
    return (
        isinstance(value, str)
        and value not in {"", ".", ".."}
        and "/" not in value
        and "\\" not in value
        and "\x00" not in value
        and Path(value).name == value
    )


def _read_pending(case_path: Path) -> dict[str, object] | None:
    """The pending record of ``case_path`` checked against this case JSON; ``None`` when there is none.

    :class:`_UntrustedRecord` when it is not this case JSON's record; :class:`CaseJsonRecoveryError`
    when it cannot be read.
    """
    pending = pending_case_json_write_path(case_path)
    try:
        descriptor, _status = _open_unlinked(pending)
    except FileNotFoundError:
        return None
    except CaseJsonLinkError as exc:
        raise _UntrustedRecord("the pending record is a symbolic link") from exc
    except _Replaced:
        raise
    except OSError as exc:
        raise CaseJsonRecoveryError(f"pending case JSON write record unreadable ({pending}): {exc}") from exc
    with os.fdopen(descriptor, "rb") as handle:
        data = handle.read()
    try:
        record = json.loads(data.decode("utf-8"))
    except ValueError as exc:
        raise _UntrustedRecord(f"the pending record is not JSON: {exc}") from exc
    if not isinstance(record, dict):
        raise _UntrustedRecord("the pending record is not a JSON object")
    if record.get("version") != _PENDING_VERSION:
        raise _UntrustedRecord(f"the pending record has format {record.get('version')!r}, not {_PENDING_VERSION}")
    body = {key: value for key, value in record.items() if key != "digest"}
    if record.get("digest") != _record_digest(body):
        raise _UntrustedRecord("the pending record's digest does not match its contents")
    previous = record.get("previous")
    if (
        record.get("case_json") != case_path.name
        or not _plain_file_name(record.get("database"))
        or not isinstance(record.get("token"), str)
        or not _TOKEN.fullmatch(str(record.get("token")))
        or not isinstance(record.get("written_sha256"), str)
        or not _SHA256.fullmatch(str(record.get("written_sha256")))
        or not isinstance(previous, dict)
        or set(previous) != {"case_json", "audit"}
        or not all(value is None or isinstance(value, str) for value in previous.values())
    ):
        raise _UntrustedRecord("the pending record does not name this case JSON, a DB next to it and a commit token")
    return record


def _record_committed(case_path: Path, record: Mapping[str, object]) -> bool:
    database = case_path.with_name(str(record["database"]))
    if database.is_symlink():
        raise _UntrustedRecord("the case DB named by the pending record is a symbolic link")
    return case_json_commit_recorded(database, str(record["token"]))


def _previous(record: Mapping[str, object]) -> Mapping[str, object]:
    previous = record["previous"]
    return previous if isinstance(previous, Mapping) else {}


def _check_bound(record: Mapping[str, object], current: str | None) -> None:
    """:class:`_UntrustedRecord` unless the case JSON on disk (``current``) is the one the record saved or wrote.

    WHY: a record copied from another case (or forged) would otherwise put that case's files in place of this one's.
    """
    saved = _previous(record).get("case_json")
    known = {str(record["written_sha256"])}
    if isinstance(saved, str):
        known.add(_sha256_text(saved))
    if current is None and saved is not None:
        raise _UntrustedRecord("the case JSON the record saved is missing, not the one it wrote")
    if current is not None and _sha256_text(current) not in known:
        raise _UntrustedRecord("the case JSON on disk is neither the one the record saved nor the one it wrote")


def _restore(case_path: Path, record: Mapping[str, object]) -> None:
    """Put back the case JSON and its audit receipt the record saved, after checking the record is theirs."""
    audit_path = audit_path_for(case_path)
    for path in (case_path, audit_path):
        if path.is_symlink():
            raise _UntrustedRecord(f"{path.name} is a symbolic link")
    _check_bound(record, _read_text_or_none(case_path))
    previous = _previous(record)
    for path, text in ((case_path, previous.get("case_json")), (audit_path, previous.get("audit"))):
        if isinstance(text, str):
            atomic_write_bytes(path, text.encode("utf-8"))
        else:
            path.unlink(missing_ok=True)


def _quarantine(case_path: Path, reason: str) -> None:
    pending = pending_case_json_write_path(case_path)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    aside = case_path.with_name(f"{case_path.name}.pending.rejected-{stamp}-{uuid.uuid4().hex[:8]}.json")
    try:
        os.replace(pending, aside)
        fsync_folder(case_path.parent)
    except OSError as exc:
        raise CaseJsonRecoveryError(f"pending case JSON write record refused ({reason}) and not set aside: {exc}") from exc
    LOGGER.warning("refused the pending case JSON write record of %s (%s); set aside as %s", case_path, reason, aside.name)


def settle_pending_case_json_write(case_path: Path) -> str | None:
    """Settle the pending write of ``case_path`` (caller holds its lock): ``"kept"``, ``"restored"``,
    ``"rejected"`` (the record was not this case JSON's and was set aside, nothing written) or ``None``.

    :class:`CaseJsonRecoveryError` when it cannot be settled; the pending record then stays for the next try.
    """
    case_path = case_json_path(case_path)
    pending = pending_case_json_write_path(case_path)
    try:
        record = _read_pending(case_path)
        if record is None:
            return None
        committed = _record_committed(case_path, record)
        if not committed:
            _restore(case_path, record)
        pending.unlink()
        fsync_folder(case_path.parent)
    except _UntrustedRecord as reason:
        _quarantine(case_path, str(reason))
        return "rejected"
    except (OSError, sqlite3.Error) as exc:
        if isinstance(exc, CaseJsonRecoveryError):
            raise
        raise CaseJsonRecoveryError(f"pending case JSON write not settled ({pending}): {exc}") from exc
    outcome = "kept" if committed else "restored"
    LOGGER.warning("settled a pending case JSON write of %s: %s", case_path, outcome)
    return outcome


def _identity(path: Path) -> tuple[int, int, int] | None:
    try:
        status = path.lstat()
    except FileNotFoundError:
        return None
    return (status.st_ino, status.st_mtime_ns, status.st_size)


def _read_unchanged(case_path: Path) -> tuple[str | None, bool]:
    """The case JSON's exact text and whether one file was read whole (not replaced between open and the end).

    :class:`CaseJsonLinkError` at once when the case JSON is a link (dangling or not); a link is never read.
    """
    try:
        descriptor, before = _open_unlinked(case_path)
    except FileNotFoundError:
        return None, True
    except _Replaced:
        return None, False
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        data = handle.read()
    try:
        after = os.lstat(case_path)
    except FileNotFoundError:
        return None, False
    same = {(item.st_ino, item.st_mtime_ns, item.st_size) for item in (before, opened, after)}
    return data.decode("utf-8"), len(same) == 1


def read_committed_case_json(case_path: Path) -> str | None:
    """The case JSON's text as last committed (``None``: no case JSON), without the lock and without writing.

    WHY: a reader must neither wait for a writer (a bulk write holds the lock for seconds) nor see a
    write its DB has not committed. With a pending record, the DB says which text is committed: the
    file on disk (token committed) or the one the record saved. The record and the file are read
    between two looks at the record, so a write that starts, fails and is put back meanwhile is seen.
    A record that is not this case JSON's is ignored here (a warning) and set aside by the next writer.
    """
    case_path = case_json_path(case_path)
    if str(case_path) in _held_paths():
        return _read_text_or_none(case_path)
    pending = pending_case_json_write_path(case_path)
    for _attempt in range(READ_ATTEMPTS):
        before = _identity(pending)
        text, whole = _read_unchanged(case_path)
        if not whole or _identity(pending) != before:
            time.sleep(READ_RETRY_SECONDS)
            continue
        if before is None:
            return text
        try:
            record = _read_pending(case_path)
            if record is None:
                continue
            _check_bound(record, text)
            committed = _record_committed(case_path, record)
        except _Replaced:
            time.sleep(READ_RETRY_SECONDS)
            continue
        except _UntrustedRecord as reason:
            LOGGER.warning("ignored the pending case JSON write record of %s: %s", case_path, reason)
            return text
        except sqlite3.Error as exc:
            raise CaseJsonRecoveryError(f"case DB of a pending case JSON write unreadable ({case_path}): {exc}") from exc
        if _identity(pending) != before:
            time.sleep(READ_RETRY_SECONDS)
            continue
        if committed:
            return text
        saved = _previous(record).get("case_json")
        return saved if isinstance(saved, str) else None
    raise CaseJsonRecoveryError(f"case JSON kept changing while it was read: {case_path}")
