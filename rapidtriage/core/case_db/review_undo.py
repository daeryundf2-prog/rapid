"""Undo writes in the review history (design viewer-keys re-review P2).

The console's Z puts a row back to the review state it had before a verdict. The write is
an ordinary mark write: the stored mark's ``reviewer`` / ``status_by`` / ``status_at`` become
the examiner who pressed Z and that time (forensic rule: the actor is whoever wrote). So the
history still says what happened, a Z write carries, per target, ``undo_of_version`` -- the
history version of the verdict it undoes -- and its ``review_mark_history`` row records:

* ``kind`` -- ``"undo"`` (``""`` for every other write);
* ``undone_version`` -- that version;
* ``undone_reviewer`` -- the actor of that version;
* ``restored_version`` / ``restored_reviewer`` / ``restored_at`` -- the verdict the undo puts
  back: the newest version before ``undone_version`` that set the verdict, its actor and time
  (``NULL`` / ``""`` when the row had no verdict before). When that version was itself an
  undo, its own restored verdict is named, so the original author stays visible.

Only the mark's current version can be undone (re-review P3-D1): ``undo_of_version`` must be
the newest history version of the mark at the write, else :class:`ReviewUndoVersionError`
(422) and nothing is written -- the append-only history never records an undo of a version
that does not exist or was already superseded.

Schema extension (idempotent): the columns are added to existing DBs; older rows keep the
defaults (no backfill: an undo was not recorded before). A read-only DB not migrated yet
reads as if every row were an ordinary write.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping

from .base import CaseDatabaseError
from .review_conflict import EXPECTATION_KEYS, mark_version
from .schema import register_schema_extension

__all__ = [
    "TARGET_CARRIED_KEYS",
    "UNDO_KIND",
    "UNDO_OF_VERSION_KEY",
    "ReviewUndoVersionError",
    "check_undo_versions",
    "ensure_review_undo_columns",
    "history_undo_select_sql",
    "undo_detail",
    "verdict_undo",
]

UNDO_OF_VERSION_KEY = "undo_of_version"
UNDO_KIND = "undo"
# Per-target keys a batch request carries through locator resolution to the write.
TARGET_CARRIED_KEYS = (*EXPECTATION_KEYS, UNDO_OF_VERSION_KEY)

_COLUMNS = (
    ("kind", "TEXT NOT NULL DEFAULT ''"),
    ("undone_version", "INTEGER"),
    ("undone_reviewer", "TEXT NOT NULL DEFAULT ''"),
    ("restored_version", "INTEGER"),
    ("restored_reviewer", "TEXT NOT NULL DEFAULT ''"),
    ("restored_at", "TEXT NOT NULL DEFAULT ''"),
)
_DEFAULTS = {
    "kind": "''",
    "undone_version": "NULL",
    "undone_reviewer": "''",
    "restored_version": "NULL",
    "restored_reviewer": "''",
    "restored_at": "''",
}


class ReviewUndoVersionError(CaseDatabaseError):
    """``undo_of_version`` is not the mark's current version; nothing was written (422)."""


def _history_columns(connection: sqlite3.Connection) -> set[str]:
    return {str(row[1]) for row in connection.execute("PRAGMA table_info(review_mark_history)")}


def ensure_review_undo_columns(connection: sqlite3.Connection) -> None:
    """Add the undo columns (``kind`` … ``restored_at``) to ``review_mark_history``."""
    present = _history_columns(connection)
    if not present:
        return
    for column, definition in _COLUMNS:
        if column in present:
            continue
        try:
            connection.execute(f"ALTER TABLE review_mark_history ADD COLUMN {column} {definition}")
        except sqlite3.OperationalError as exc:
            # Another connection added it between the check and the ALTER (concurrent first open).
            if "duplicate column" not in str(exc).lower():
                raise


def history_undo_select_sql(connection: sqlite3.Connection) -> str:
    """The undo columns of a history row, in ``_COLUMNS`` order (defaults for a column not migrated yet)."""
    present = _history_columns(connection)
    return ", ".join(
        name if name in present else f"{_DEFAULTS[name]} AS {name}" for name, _ in _COLUMNS
    )


def _undo_version(raw: object) -> int | None:
    """A target's ``undo_of_version`` (``None`` when the write is no undo); not a positive integer → 400."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool) or not (
        (isinstance(raw, int) and raw >= 1) or (isinstance(raw, str) and raw.isdigit() and int(raw) >= 1)
    ):
        raise CaseDatabaseError("undo_of_version must be a positive integer")
    return int(raw)


def check_undo_versions(connection: sqlite3.Connection, case_id: str, targets: Iterable[Mapping[str, object]]) -> None:
    """Every ``undo_of_version`` names its mark's current version (checked before the first write)."""
    for target in targets:
        version = _undo_version(target.get(UNDO_OF_VERSION_KEY))
        if version is None:
            continue
        target_type, target_id = str(target["target_type"]), str(target["target_id"])
        current = mark_version(connection, case_id, target_type, target_id)
        if version != current:
            raise ReviewUndoVersionError(
                f"되돌릴 수 있는 것은 지금 판정(v{current})뿐입니다: {target_type}:{target_id}의 "
                f"undo_of_version v{version}은 현재 버전이 아니라 아무것도 바꾸지 않았습니다."
            )


def _sets_verdict(changed_fields: str, previous: str, current: str) -> bool:
    """The ``review_verdict`` rule: ``status`` changed, except a new mark created without a verdict."""
    try:
        changed = json.loads(changed_fields or "[]")
        before = json.loads(previous or "{}")
        after = json.loads(current or "{}")
    except json.JSONDecodeError:
        return False
    if "status" not in changed:
        return False
    return not (
        isinstance(before, dict)
        and before.get("status") is None
        and isinstance(after, dict)
        and after.get("status") == "unreviewed"
    )


def _restored_verdict(
    connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str, undone_version: int
) -> tuple[int | None, str, str]:
    """``(version, actor, time)`` of the verdict in force just before ``undone_version``.

    When that verdict was put back by an earlier Z, the verdict that Z restored is named instead
    (worked out again from that Z's ``undone_version``, so older undo rows need no stored value).
    """
    columns = _history_columns(connection)
    undo_sql = "kind, undone_version" if {"kind", "undone_version"} <= columns else "'' AS kind, NULL AS undone_version"
    rows = connection.execute(
        f"SELECT version, actor, changed_at, changed_fields_json, previous_json, current_json, {undo_sql} "
        "FROM review_mark_history WHERE case_id = ? AND target_type = ? AND target_id = ? AND version < ? "
        "ORDER BY version DESC",
        (case_id, target_type, target_id, undone_version),
    ).fetchall()
    for row in rows:
        if not _sets_verdict(str(row[3] or ""), str(row[4] or ""), str(row[5] or "")):
            continue
        if str(row[6] or "") == UNDO_KIND and row[7] is not None and int(row[7]) < int(row[0]):
            return _restored_verdict(connection, case_id, target_type, target_id, int(row[7]))
        return int(row[0]), str(row[1] or ""), str(row[2] or "")
    return None, "", ""


def undo_detail(
    connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str, raw: object
) -> dict[str, object] | None:
    """The undo record of a target's ``undo_of_version`` (``None`` when the write is no undo).

    Call before the write's own history row exists; :func:`check_undo_versions` already
    confirmed the version is the mark's current one.
    """
    version = _undo_version(raw)
    if version is None:
        return None
    row = connection.execute(
        "SELECT actor FROM review_mark_history WHERE case_id = ? AND target_type = ? AND target_id = ? "
        "AND version = ? LIMIT 1",
        (case_id, target_type, target_id, version),
    ).fetchone()
    restored_version, restored_reviewer, restored_at = _restored_verdict(
        connection, case_id, target_type, target_id, version
    )
    return {
        "kind": UNDO_KIND,
        "undone_version": version,
        "undone_reviewer": str(row[0] or "") if row else "",
        "restored_version": restored_version,
        "restored_reviewer": restored_reviewer,
        "restored_at": restored_at,
    }


register_schema_extension(ensure_review_undo_columns)


def verdict_undo(
    connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str
) -> dict[str, object] | None:
    """What the Z write that set the mark's current verdict undid and restored; ``None`` otherwise.

    The verdict-setting write is the newest history version whose changed fields name ``status``.
    The review board's 판정자 tooltip says "kim v2 취소 → lee v1 판정 복원 (되돌린 사람 kim)":
    ``undone_version`` / ``undone_reviewer``, ``restored_version`` / ``restored_reviewer`` /
    ``restored_at`` and ``actor`` (who pressed Z).
    """
    if "kind" not in _history_columns(connection):
        return None
    row = connection.execute(
        f"SELECT {history_undo_select_sql(connection)}, actor FROM review_mark_history "
        "WHERE case_id = ? AND target_type = ? AND target_id = ? AND changed_fields_json LIKE '%\"status\"%' "
        "ORDER BY version DESC LIMIT 1",
        (case_id, target_type, target_id),
    ).fetchone()
    if row is None or str(row[0] or "") != UNDO_KIND or row[1] is None:
        return None
    return {
        "undone_version": int(row[1]),
        "undone_reviewer": str(row[2] or ""),
        "restored_version": int(row[3]) if row[3] is not None else None,
        "restored_reviewer": str(row[4] or ""),
        "restored_at": str(row[5] or ""),
        "actor": str(row[6] or ""),
    }
