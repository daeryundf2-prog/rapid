"""Why a collector could not read something, as a machine-readable code.

A live Windows triage leaves three very different kinds of collection failure
behind, and until now a ``parser_errors`` entry carried only the exception name
and its message, so the 분석관 could not tell them apart:

``locked``
    Windows itself holds the file (registry hives, ``Windows.edb``, EVTX files
    in use). Re-running changes nothing — the file has to be read from a volume
    shadow copy.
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
import sqlite3
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Iterable, Mapping

REASON_LOCKED = "locked"
REASON_PERMISSION = "permission"
REASON_BUSY = "busy"
REASON_IO = "io"
REASON_CORRUPT = "corrupt"
REASON_PARTLY_READ = "sqlite-read-in-part"
REASON_UNSUPPORTED = "unsupported-compression"
REASON_UNKNOWN = "unknown"

#: Every reason code, in triage order (what the analyst can act on first).
PARSER_ERROR_REASONS = (REASON_LOCKED, REASON_PERMISSION, REASON_BUSY, REASON_IO, REASON_CORRUPT, REASON_PARTLY_READ, REASON_UNSUPPORTED, REASON_UNKNOWN)

REASON_LABELS_KO = {
    REASON_LOCKED: "윈도우가 잠근 파일 (섀도 복사본 필요)",
    REASON_PERMISSION: "권한 부족 (권한 상승 후 재수집)",
    REASON_BUSY: "다른 연결이 데이터베이스를 잠금 (잠금이 풀린 뒤 재수집)",
    REASON_IO: "입출력 오류",
    REASON_CORRUPT: "파일 손상·형식 불일치",
    REASON_PARTLY_READ: "기록은 읽었지만 손상되었거나 저장이 끝나지 않은 흔적이 있는 DB",
    REASON_UNSUPPORTED: "이 설치에서 풀지 못하는 압축 방식",
    REASON_UNKNOWN: "원인 미상",
}

#: The one next action a locked artifact needs; the analyst reads it in the run
#: summary instead of re-running the same collection and getting the same error.
LOCKED_NEXT_ACTION_KO = "윈도우가 사용 중인 파일입니다. 볼륨 섀도 복사본(VSS)에서 읽어야 합니다."

NEXT_ACTIONS_KO = {REASON_LOCKED: LOCKED_NEXT_ACTION_KO}

# ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION / ERROR_BUSY /
# ERROR_USER_MAPPED_FILE: the file exists and is readable in principle, another
# handle holds it.
_LOCKED_WINERRORS = frozenset({32, 33, 170, 1224})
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


def classify_collector_error(exc: BaseException) -> str:
    """Reason code for an exception that ended (part of) a collection."""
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
