"""Why a collector could not read something, as a machine-readable code.

A live Windows triage leaves three very different kinds of collection failure
behind, and until now a ``parser_errors`` entry carried only the exception name
and its message, so the 분석관 could not tell them apart:

``locked``
    Another program or Windows itself holds the file (registry hives,
    ``Windows.edb``, EVTX files in use). It can be read once that program is
    closed, or from a volume shadow copy.
``permission``
    The ACL keeps the process out (another user's profile, ``Prefetch``).
    Re-running elevated works.
``busy``
    Another connection holds a database lock (SQLite ``BUSY``/``LOCKED``). The
    bytes are fine; reading again once that program lets go works.
``io``
    The read itself failed (device error, missing path, truncated read, a
    closed pipe).
``corrupt``
    The bytes are not what the parser expects; a retry yields the same error.
``unsupported-compression``
    The bytes are fine, but this installation has no decoder for them.
``source-cut``
    The file ends early or a part of it is damaged: what was in that part is in
    no result. A retry yields the same.
``unknown``
    Anything else — a bug in the collector, usually.

The classification uses the exception type and the code of the layer that
raised it, each read in its own number space: the Win32 ``winerror``, the
SQLite primary result code (``sqlite_errorcode``) and the POSIX ``errno``. It
never matches on message text, which is localized by the OS and differs per
Windows build.
"""

from __future__ import annotations

import binascii
import builtins
import errno
import gzip
import lzma
import os
import re
import sqlite3
import struct
import sys
import tarfile
import zipfile
import zlib
from collections.abc import Iterable, Mapping

if sys.platform == "win32":
    import _winapi

REASON_LOCKED = "locked"
REASON_PERMISSION = "permission"
REASON_BUSY = "busy"
REASON_IO = "io"
REASON_CORRUPT = "corrupt"
REASON_PARTLY_READ = "sqlite-read-in-part"
REASON_UNSUPPORTED = "unsupported-compression"
REASON_CUT = "source-cut"
REASON_UNKNOWN = "unknown"

#: Every reason code, in triage order (what the analyst can act on first).
PARSER_ERROR_REASONS = (REASON_LOCKED, REASON_PERMISSION, REASON_BUSY, REASON_IO, REASON_CORRUPT, REASON_CUT, REASON_PARTLY_READ, REASON_UNSUPPORTED, REASON_UNKNOWN)

UNREAD_REASONS = frozenset({REASON_LOCKED, REASON_PERMISSION, REASON_IO})
"""The file itself could not be read, whatever its content is."""

REASON_LABELS_KO = {
    REASON_LOCKED: "다른 프로그램이나 Windows가 쓰고 있어 열지 못한 파일",
    REASON_PERMISSION: "권한 부족 (권한 상승 후 재수집)",
    REASON_BUSY: "다른 연결이 데이터베이스를 잠금 (잠금이 풀린 뒤 재수집)",
    REASON_IO: "입출력 오류",
    REASON_CORRUPT: "파일 손상·형식 불일치",
    REASON_CUT: "잘렸거나 일부가 손상되어 기록이 빠진 파일",
    REASON_PARTLY_READ: "기록은 읽었지만 손상되었거나 저장이 끝나지 않은 흔적이 있는 DB",
    REASON_UNSUPPORTED: "이 설치에서 풀지 못하는 압축 방식",
    REASON_UNKNOWN: "원인 미상",
}

#: The one next action a locked artifact needs; the analyst reads it in the run
#: summary instead of re-running the same collection and getting the same error.
LOCKED_NEXT_ACTION_KO = "다른 프로그램이나 Windows가 쓰고 있는 파일입니다. 그 프로그램을 닫고 다시 처리하거나 볼륨 섀도 복사본(VSS)에서 읽어야 합니다."

NEXT_ACTIONS_KO = {REASON_LOCKED: LOCKED_NEXT_ACTION_KO}

# ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION / ERROR_BUSY /
# ERROR_USER_MAPPED_FILE: the file exists and is readable in principle, another
# handle holds it.
_LOCKED_WINERRORS = frozenset({32, 33, 170, 1224})
_SHARE_ALL = 7
# ERROR_ACCESS_DENIED / ERROR_PRIVILEGE_NOT_HELD / ERROR_LOGON_FAILURE.
_PERMISSION_WINERRORS = frozenset({5, 1314, 1326})
# ERROR_FILE_CORRUPT / ERROR_DISK_CORRUPT / ERROR_INVALID_EA_HANDLE(registry).
_CORRUPT_WINERRORS = frozenset({1392, 1393, 1015})

# POSIX errno only: Win32 codes arrive as ``winerror`` (Python maps them to an
# errno such as EACCES), so a bare errno 32/33 is EPIPE/EDOM, never a lock.
_LOCKED_ERRNOS = frozenset({errno.EBUSY, errno.ETXTBSY, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK})
_PERMISSION_ERRNOS = frozenset({errno.EACCES, errno.EPERM})

# SQLite primary result codes (``sqlite_errorcode & 0xff``).
_SQLITE_BUSY_CODES = frozenset({5, 6})  # SQLITE_BUSY, SQLITE_LOCKED
_SQLITE_PERMISSION_CODES = frozenset({3, 23})  # SQLITE_PERM, SQLITE_AUTH
_SQLITE_IO_CODES = frozenset({10, 13, 14})  # SQLITE_IOERR, SQLITE_FULL, SQLITE_CANTOPEN

#: Decoder errors that subclass ``OSError`` or ``Exception`` but mean the bytes
#: are not the format (checked before the ``OSError`` → ``io`` rule).
_FORMAT_ERROR_TYPES: tuple[type[BaseException], ...] = (gzip.BadGzipFile, zipfile.BadZipFile, tarfile.ReadError)

#: Exception types that mean "the bytes are not what this parser expects".
#: ``ValueError`` covers ``json.JSONDecodeError``, ``UnicodeDecodeError`` and
#: the ``plistlib``/datetime parse failures the providers raise.
_CORRUPT_TYPES: tuple[type[BaseException], ...] = (
    ValueError,
    EOFError,
    struct.error,
    sqlite3.DatabaseError,
    zlib.error,
    lzma.LZMAError,
    binascii.Error,
)


def _int_code(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _reason_from_codes(*, winerror: int | None, sqlite_code: int | None, number: int | None) -> str | None:
    """Reason from the raising layer's own code, most specific layer first; ``None`` when no code decides."""
    if winerror is not None:
        if winerror in _LOCKED_WINERRORS:
            return REASON_LOCKED
        if winerror in _PERMISSION_WINERRORS:
            return REASON_PERMISSION
        if winerror in _CORRUPT_WINERRORS:
            return REASON_CORRUPT
    if sqlite_code is not None:
        primary = sqlite_code & 0xFF
        if primary in _SQLITE_BUSY_CODES:
            return REASON_BUSY
        if primary in _SQLITE_PERMISSION_CODES:
            return REASON_PERMISSION
        if primary in _SQLITE_IO_CODES:
            return REASON_IO
        return REASON_CORRUPT
    if number is not None:
        if number in _LOCKED_ERRNOS:
            return REASON_LOCKED
        if number in _PERMISSION_ERRNOS:
            return REASON_PERMISSION
    return None


def held_by_another_program(path: str | os.PathLike[str], exc: BaseException) -> bool:
    """Whether ``exc`` says that Windows refused ``path`` because another program has it open, or has a part of it locked.

    WHY: format: ``open`` maps a sharing violation (Win32 32) and a denied access (Win32 5) to the same errno 13."""
    if sys.platform != "win32" or not isinstance(exc, PermissionError):
        return False
    if exc.winerror is not None:
        return exc.winerror in _LOCKED_WINERRORS
    try:
        handle = _winapi.CreateFile(os.fspath(path), _winapi.GENERIC_READ, _SHARE_ALL, 0, _winapi.OPEN_EXISTING, 0, 0)
    except OSError as refused:
        return refused.winerror in _LOCKED_WINERRORS
    _winapi.CloseHandle(handle)
    # WHY: format: Windows decides on the permission when a file is opened, so a read that is refused later meets a lock.
    return exc.filename is None


def classify_collector_error(exc: BaseException) -> str:
    """Reason code for an exception that ended (part of) a collection."""
    if isinstance(getattr(exc, "filename", None), str) and held_by_another_program(exc.filename, exc):  # type: ignore[attr-defined]
        return REASON_LOCKED
    coded = _reason_from_codes(
        winerror=_int_code(getattr(exc, "winerror", None)),
        sqlite_code=_int_code(getattr(exc, "sqlite_errorcode", None)) if isinstance(exc, sqlite3.Error) else None,
        number=_int_code(getattr(exc, "errno", None)) if isinstance(exc, OSError) else None,
    )
    if coded is not None:
        return coded
    if isinstance(exc, _FORMAT_ERROR_TYPES):
        return REASON_CORRUPT
    if isinstance(exc, PermissionError):
        return REASON_PERMISSION
    if isinstance(exc, OSError):
        # Every remaining OSError is the read itself failing (EIO, ENOENT,
        # ENODEV, EPIPE, a timed-out network path).
        return REASON_IO
    if isinstance(exc, _CORRUPT_TYPES):
        return REASON_CORRUPT
    return REASON_UNKNOWN


def classify_row_parser_error(details: Mapping[str, object]) -> str:
    """Reason code for a provider row flagged ``parser_error``.

    The provider knows best: a row may carry its own ``reason`` /
    ``reason_code`` (classified where the exception was caught) or the
    ``winerror`` / ``sqlite_errorcode`` / ``errno`` of the failed read. An
    ``error_type`` naming an ``OSError`` class is a failed read, not bad bytes.
    Without any of these, a parser-error row means the provider reached the
    data and could not parse it.
    """
    if not isinstance(details, Mapping):
        return REASON_CORRUPT
    for key in ("reason", "reason_code"):
        reason = details.get(key)
        if isinstance(reason, str) and reason in PARSER_ERROR_REASONS:
            return reason
    number = _int_code(details.get("errno"))
    coded = _reason_from_codes(
        winerror=_int_code(details.get("winerror")),
        sqlite_code=_int_code(details.get("sqlite_errorcode")),
        number=number,
    )
    if coded is not None:
        return coded
    if number is not None:
        return REASON_IO
    error_type = getattr(builtins, str(details.get("error_type") or ""), None)
    if isinstance(error_type, type) and issubclass(error_type, OSError):
        return classify_collector_error(error_type())
    return REASON_CORRUPT


def is_empty_file(path: str | os.PathLike[str]) -> bool:
    """Whether the evidence file holds no byte, so that nothing of it can be lost."""
    try:
        return not os.path.getsize(path) and not has_only_a_log(path)
    except OSError:
        return False


_RECYCLED = re.compile(r"(?:\d+-)?\$i[0-9a-z]{6}(?:\.|$)", re.IGNORECASE)


def is_recycle_record(path: str | os.PathLike[str]) -> bool:
    """WHY: format: the record that Windows keeps of a file in the recycle bin has the extension of that file and is binary: it
    begins with the version 1 or 2 in eight bytes. A file of the examined user can have such a name too,
    also in a recycled folder."""
    if _RECYCLED.match(os.path.basename(path)) is None:
        return False
    if os.path.dirname(path).lower().replace("\\", "/").split("/")[-2:-1] == ["$recycle.bin"]:
        return True
    try:
        with open(path, "rb") as stream:
            return stream.read(8) in (b"\1" + bytes(7), b"\2" + bytes(7))
    except OSError:
        return False


def has_only_a_log(path: str | os.PathLike[str]) -> bool:
    """WHY: format: SQLite writes new records to the ``-wal`` file first; beside an empty database they are all there is."""
    try:
        return not os.path.getsize(path) and os.path.getsize(f"{os.fspath(path)}-wal") > 0
    except OSError:
        return False


def failed_read_reason(path: str | os.PathLike[str], exc: BaseException) -> str:
    """What is recorded for a file that could not be read; :func:`read_failure_text` words it for the examiner."""
    return "다른 프로그램이나 Windows가 쓰고 있어 열지 못함" if held_by_another_program(path, exc) else f"{type(exc).__name__}: {exc}"


_SYSTEM_ERROR = re.compile(r"\[(Errno|WinError) (\d+)\]")


def read_failure_text(recorded: str) -> str:
    """Korean words for a failed read that was recorded as ``ExceptionName: message`` or as the system's own
    ``[Errno 13] ...``; a Korean reason stays as it is."""
    name, separator, message = recorded.partition(": ")
    failure = getattr(builtins, name, None)
    if system := _SYSTEM_ERROR.match(recorded):
        failure = type(OSError(int(system[2]), "")) if system[1] == "Errno" else OSError
        locked = system[1] == "WinError" and int(system[2]) in _LOCKED_WINERRORS
        if locked or system[1] == "WinError" and int(system[2]) in _PERMISSION_WINERRORS:
            failure = PermissionError
    if isinstance(failure, type) and issubclass(failure, PermissionError):
        return "열 권한이 없거나 다른 프로그램이 쓰는 중"
    if isinstance(failure, type) and issubclass(failure, OSError):
        return "읽는 중 입출력 오류"
    text = message if separator and name.isidentifier() and name.isascii() else recorded
    if any("가" <= char <= "힣" for char in text):
        return text
    return "손상되었거나 형식이 맞지 않음"


_EXCEPTION = re.compile(r" ?\([A-Z]\w*(?:Error|Exception|File)(?:: .*?)?\)(?=[.,; ]|$)|[,:] [A-Z]\w*(?:Error|Exception)\b(?=[.,;)]|$)")


def without_exception(text: str) -> str:
    """``text`` without the exception that a collector put in brackets; the stored record keeps it."""
    return _EXCEPTION.sub("", text)


def _in_triage_order(counts: Mapping[str, int]) -> dict[str, int]:
    """Known reasons first, in triage order; anything else (an older output)
    keeps a stable alphabetical tail."""
    return {reason: counts[reason] for reason in PARSER_ERROR_REASONS if reason in counts} | {
        reason: count for reason, count in sorted(counts.items()) if reason not in PARSER_ERROR_REASONS
    }


def reason_counts(parser_errors: Iterable[object]) -> dict[str, int]:
    """``{reason: count}`` over ``parser_errors`` entries, truncated row errors
    included: by their own reasons (``truncated_row_error_reasons``), or, in
    an output written before that breakdown, as the absorbing entry's reason."""
    counts: dict[str, int] = {}
    for entry in parser_errors:
        if not isinstance(entry, Mapping):
            continue
        reason = entry.get("reason")
        reason = str(reason) if isinstance(reason, str) and reason else REASON_UNKNOWN
        counts[reason] = counts.get(reason, 0) + 1
        breakdown = entry.get("truncated_row_error_reasons")
        if isinstance(breakdown, Mapping):
            for absorbed, count in breakdown.items():
                if isinstance(count, int) and not isinstance(count, bool) and count > 0:
                    counts[str(absorbed)] = counts.get(str(absorbed), 0) + count
            continue
        try:
            truncated = int(entry.get("truncated_row_errors") or 0)
        except (TypeError, ValueError):
            truncated = 0
        counts[reason] += max(0, truncated)
    return _in_triage_order(counts)


def merge_reason_counts(sources: Iterable[object]) -> dict[str, int]:
    """Sum ``{reason: count}`` mappings (per-collector summaries -> run summary)."""
    totals: dict[str, int] = {}
    for source in sources:
        if not isinstance(source, Mapping):
            continue
        for reason, count in source.items():
            try:
                value = int(count)
            except (TypeError, ValueError):
                continue
            if value:
                totals[str(reason)] = totals.get(str(reason), 0) + value
    return _in_triage_order(totals)


def collector_error_entry(exc: BaseException, *, kind: str, collector_name: str) -> dict[str, object]:
    """``parser_errors`` entry for a collector exception: the fields the record
    always had plus the reason code and, where there is one, the next action."""
    reason = classify_collector_error(exc)
    entry: dict[str, object] = {
        "kind": kind,
        "collector": collector_name,
        "error_type": type(exc).__name__,
        "message": str(exc),
        "reason": reason,
    }
    if isinstance(filename := getattr(exc, "filename", None), str) and filename:
        entry["path"] = filename
    action = NEXT_ACTIONS_KO.get(reason)
    if action:
        entry["next_action"] = action
    return entry


def reason_next_actions(counts: Mapping[str, int]) -> list[str]:
    """The next-action lines for the reasons present, in triage order."""
    return [
        NEXT_ACTIONS_KO[reason]
        for reason in PARSER_ERROR_REASONS
        if reason in NEXT_ACTIONS_KO and int(counts.get(reason) or 0) > 0
    ]


def parser_error_reason_summary(parser_errors: Iterable[object]) -> dict[str, object]:
    """Summary block for a per-kind payload: reason counts plus next actions."""
    counts = reason_counts(parser_errors)
    if not counts:
        return {}
    summary: dict[str, object] = {"parser_error_reasons": counts}
    next_actions = reason_next_actions(counts)
    if next_actions:
        summary["parser_error_next_actions"] = next_actions
    return summary
