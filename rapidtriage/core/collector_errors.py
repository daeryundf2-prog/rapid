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
``io``
    The read itself failed (device error, missing path, truncated read).
``corrupt``
    The bytes are not what the parser expects; a retry yields the same error.
``unknown``
    Anything else — a bug in the collector, usually.

The classification uses the exception type, ``errno`` and (on Windows)
``winerror`` only; it never matches on message text, which is localized by the
OS and differs per Windows build.
"""

from __future__ import annotations

import binascii
import errno
import lzma
import sqlite3
import struct
import zlib
from collections.abc import Iterable, Mapping

REASON_LOCKED = "locked"
REASON_PERMISSION = "permission"
REASON_IO = "io"
REASON_CORRUPT = "corrupt"
REASON_UNKNOWN = "unknown"

#: Every reason code, in triage order (what the analyst can act on first).
PARSER_ERROR_REASONS = (REASON_LOCKED, REASON_PERMISSION, REASON_IO, REASON_CORRUPT, REASON_UNKNOWN)

REASON_LABELS_KO = {
    REASON_LOCKED: "윈도우가 잠근 파일 (섀도 복사본 필요)",
    REASON_PERMISSION: "권한 부족 (권한 상승 후 재수집)",
    REASON_IO: "입출력 오류",
    REASON_CORRUPT: "파일 손상·형식 불일치",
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

# POSIX locks plus the two Windows sharing/lock codes that reach ``errno``
# unmapped (``OSError(32, ...)`` raised from a Win32 call).
_LOCKED_ERRNOS = frozenset(
    {errno.EBUSY, errno.ETXTBSY, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK, 32, 33}
)
_PERMISSION_ERRNOS = frozenset({errno.EACCES, errno.EPERM})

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


def classify_collector_error(exc: BaseException) -> str:
    """Reason code for an exception that ended (part of) a collection."""
    winerror = getattr(exc, "winerror", None)
    if isinstance(winerror, int):
        if winerror in _LOCKED_WINERRORS:
            return REASON_LOCKED
        if winerror in _PERMISSION_WINERRORS:
            return REASON_PERMISSION
        if winerror in _CORRUPT_WINERRORS:
            return REASON_CORRUPT
    number = getattr(exc, "errno", None)
    if isinstance(number, int):
        if number in _LOCKED_ERRNOS:
            return REASON_LOCKED
        if number in _PERMISSION_ERRNOS:
            return REASON_PERMISSION
    if isinstance(exc, PermissionError):
        return REASON_PERMISSION
    if isinstance(exc, OSError):
        # Every remaining OSError is the read itself failing (EIO, ENOENT,
        # ENODEV, a timed-out network path).
        return REASON_IO
    if isinstance(exc, _CORRUPT_TYPES):
        return REASON_CORRUPT
    return REASON_UNKNOWN


def classify_row_parser_error(details: Mapping[str, object]) -> str:
    """Reason code for a provider row flagged ``parser_error``.

    The provider knows best: a row may carry its own ``reason`` or the ``errno``
    of the failed read. Without either, a parser-error row means the provider
    reached the data and could not parse it.
    """
    if not isinstance(details, Mapping):
        return REASON_CORRUPT
    reason = details.get("reason")
    if isinstance(reason, str) and reason in PARSER_ERROR_REASONS:
        return reason
    number = details.get("errno")
    if isinstance(number, int) and not isinstance(number, bool):
        if number in _LOCKED_ERRNOS:
            return REASON_LOCKED
        if number in _PERMISSION_ERRNOS:
            return REASON_PERMISSION
        if number == errno.EIO:
            return REASON_IO
    return REASON_CORRUPT


def _in_triage_order(counts: Mapping[str, int]) -> dict[str, int]:
    """Known reasons first, in triage order; anything else (an older output)
    keeps a stable alphabetical tail."""
    return {reason: counts[reason] for reason in PARSER_ERROR_REASONS if reason in counts} | {
        reason: count for reason, count in sorted(counts.items()) if reason not in PARSER_ERROR_REASONS
    }


def reason_counts(parser_errors: Iterable[object]) -> dict[str, int]:
    """``{reason: count}`` over ``parser_errors`` entries, truncated row errors
    included (they share the reason of the entry that absorbed them)."""
    counts: dict[str, int] = {}
    for entry in parser_errors:
        if not isinstance(entry, Mapping):
            continue
        reason = entry.get("reason")
        reason = str(reason) if isinstance(reason, str) and reason else REASON_UNKNOWN
        try:
            truncated = int(entry.get("truncated_row_errors") or 0)
        except (TypeError, ValueError):
            truncated = 0
        counts[reason] = counts.get(reason, 0) + 1 + max(0, truncated)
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
