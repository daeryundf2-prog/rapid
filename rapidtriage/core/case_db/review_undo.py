"""Undo writes in the review history (design viewer-keys re-review P2).

The console's Z puts a row back to the review state it had before a verdict. The write is
an ordinary mark write: the stored mark's ``reviewer`` / ``status_by`` / ``status_at`` become
the examiner who pressed Z and that time (forensic rule: the actor is whoever wrote). So the
history still says what happened, a Z write carries, per target, ``undo_of_version`` -- the
history version of the verdict it undoes -- and its ``review_mark_history`` row records:

* ``kind`` -- ``"undo"`` (``"carry"`` for replay, ``""`` for an ordinary write);
* ``undone_version`` -- that version;
* ``undone_reviewer`` -- the actor of that version;
* ``restored_version`` / ``restored_reviewer`` / ``restored_at`` -- the verdict the undo puts
  back: the newest version before ``undone_version`` that set the verdict, its actor and time
  (``NULL`` / ``""`` when the row had no verdict before). When that version was itself an
  undo, its own restored verdict is named, so the original author stays visible.

Only the verdict in force can be undone (re-review P3-D1): ``undo_of_version`` must be the newest
history version of the mark at the write, or the version whose state the newest undo put back
(Z twice after two verdicts), else :class:`ReviewUndoVersionError` (422) and nothing is written --
the append-only history never records an undo of a version that does not exist or was superseded.

The write puts back exactly the state before ``undo_of_version`` (audit 2026-11-29 #2): the
status, report flag, verification, tags and note that version changed are stored with their
values from its ``previous_json`` (derived when the request omits them; an undo target's omitted
tags are never cleared, whatever ``keep_tags`` says); a requested value that differs
(``excluded`` for a stored ``not-relevant`` is the console's reading of the same verdict; tags
compare as a set), or a target named twice, is refused with the same 422 before any target of
the batch is written -- the restored verdict the history names is the one the write stores.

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

UNDO_OF_VERSION_KEY = "undo_of_version"
UNDO_KIND = "undo"
REPEATED_KEY = "verdict_repeated"
"""In a history snapshot: the examiner gave the same verdict again on a row whose file was not confirmed."""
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


# Review fields an undo puts back, with the value a target without a mark has.
_RESTORED_DEFAULTS: Mapping[str, object] = {
    "status": "unreviewed",
    "include_in_report": False,
    "verification_status": "unverified",
    "note": "",
    "tags": (),
}
# Stored statuses the console shows (and so sends back) as another one: ``not-relevant`` reads as
# ``excluded`` (frontend ``toReviewStatus``). A console Z naming ``excluded`` for a stored
# ``not-relevant`` asks for that same verdict; the write stores the exact prior value.
_STATUS_SHOWN_AS = {"not-relevant": "excluded"}


def _same_value(field: str, asked: object, before: object) -> bool:
    if field == "status":
        return _STATUS_SHOWN_AS.get(str(asked), str(asked)) == _STATUS_SHOWN_AS.get(str(before), str(before))
    if field == "tags":
        return set(asked) == set(before)
    return asked == before


def _review_field(field: str, value: object, default: object) -> object:
    if field == "include_in_report":
        return bool(value)
    if field == "tags":
        return [str(tag) for tag in value] if isinstance(value, list) else []
    return str(value or default)


def _review_fields(snapshot: object) -> dict[str, object]:
    """The undo-restored review fields of a history snapshot (defaults for a target without a mark)."""
    data = snapshot if isinstance(snapshot, dict) else {}
    return {field: _review_field(field, data.get(field), default) for field, default in _RESTORED_DEFAULTS.items()}


def _asked_value(requested: Mapping[str, object], field: str, before: object) -> object | None:
    """The value the write sets for ``field`` (``None`` = left as stored); ``add_tags`` merge into the tags."""
    if field == "tags":
        tags, extra = requested.get("tags"), list(requested.get("add_tags") or ())
        if tags is None and not extra:
            return None
        return [*(tags if tags is not None else before), *extra]
    value = requested.get(field)
    if value is None:
        return None
    return bool(value) if field == "include_in_report" else str(value)


def _undone_state(
    connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str, version: int
) -> tuple[dict[str, object], dict[str, object]]:
    """The review fields just before ``version`` (its ``previous_json``) and as it stored them."""
    row = connection.execute(
        "SELECT previous_json, current_json FROM review_mark_history "
        "WHERE case_id = ? AND target_type = ? AND target_id = ? AND version = ? LIMIT 1",
        (case_id, target_type, target_id, version),
    ).fetchone()
    try:
        before = json.loads(str(row[0] or "{}")) if row is not None else {}
        after = json.loads(str(row[1] or "{}")) if row is not None else {}
    except json.JSONDecodeError:
        before, after = {}, {}
    return _review_fields(before), _review_fields(after)


def _version_in_force(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> int:
    """The version whose state the mark has now: an undo of version n puts back what version n - 1 stored."""
    version = mark_version(connection, case_id, target_type, target_id)
    undone = {
        int(row[0]): int(row[1])
        for row in connection.execute(
            "SELECT version, undone_version FROM review_mark_history WHERE case_id = ? AND target_type = ? "
            "AND target_id = ? AND kind = ? AND undone_version < version",
            (case_id, target_type, target_id, UNDO_KIND),
        )
    }
    while version in undone:
        version = undone[version] - 1
    return version


def check_undo_versions(
    connection: sqlite3.Connection,
    case_id: str,
    targets: Iterable[Mapping[str, object]],
    requested: Mapping[str, object] | None = None,
) -> dict[tuple[str, str], dict[str, object]]:
    """Every Z write undoes the version in force of its mark and restores exactly the state before it.

    Checked for every target before the first write. ``requested`` holds the review fields the
    write sets (``None`` = left as stored). A value that differs from the one before the undone
    version is refused, and so is a target named twice (audit 2026-11-29 #2): the history row of
    an undo must never name a restored state the write did not put back. Returns, per undo
    target, the exact prior values the write stores: every field the request names, and every
    field the undone version changed (an omitted one is derived from that version's
    ``previous_json``, not left as the undone value).
    """
    requested = requested or {}
    restores: dict[tuple[str, str], dict[str, object]] = {}
    for target in targets:
        version = _undo_version(target.get(UNDO_OF_VERSION_KEY))
        if version is None:
            continue
        target_type, target_id = str(target["target_type"]), str(target["target_id"])
        if (target_type, target_id) in restores:
            raise ReviewUndoVersionError(
                f"{target_type}:{target_id}을(를) 한 요청에서 두 번 되돌릴 수 없어 아무것도 바꾸지 않았습니다."
            )
        current = mark_version(connection, case_id, target_type, target_id)
        if version not in (current, _version_in_force(connection, case_id, target_type, target_id)):
            raise ReviewUndoVersionError(
                f"되돌릴 수 있는 것은 지금 판정(v{current})뿐입니다: {target_type}:{target_id}의 "
                f"undo_of_version v{version}은 현재 버전이 아니라 아무것도 바꾸지 않았습니다."
            )
        prior, undone = _undone_state(connection, case_id, target_type, target_id, version)
        restore: dict[str, object] = {}
        for field, before in prior.items():
            asked = _asked_value(requested, field, before)
            if asked is not None:
                if not _same_value(field, asked, before):
                    raise ReviewUndoVersionError(
                        f"{target_type}:{target_id}의 v{version} 되돌리기는 {field}를 그 전 값 {before!r}(으)로 "
                        f"되돌려야 하는데 요청은 {asked!r}이라 아무것도 바꾸지 않았습니다."
                    )
                restore[field] = before
            elif undone[field] != before:
                restore[field] = before
        restores[(target_type, target_id)] = restore
    return restores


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
        if row[6] == "carry":
            snapshot = json.loads(row[5])
            origin = snapshot.get("carried_from") if isinstance(snapshot, dict) else None
            if isinstance(origin, dict):
                return int(row[0]), str(origin.get("status_by") or ""), str(origin.get("status_at") or "")
            return int(row[0]), "", ""
        return int(row[0]), str(row[1] or ""), str(row[2] or "")
    return None, "", ""


def undo_detail(
    connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str, raw: object
) -> dict[str, object] | None:
    """The undo record of a target's ``undo_of_version`` (``None`` when the write is no undo).

    Call before the write's own history row exists; :func:`check_undo_versions` already
    confirmed the version is the one in force.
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


def verdict_given_at(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> str:
    """When the examiner gave the verdict that a mark has now; when the mark was made, for one without a verdict.

    WHY: evidence: this time tells which content the examiner judged. ``status_at`` of a Z write is the time of the Z, but the
    verdict it puts back was given on the content shown before; a Z on a repeated verdict (:data:`REPEATED_KEY`) puts back the first one."""
    mark = connection.execute(
        "SELECT status_at, created_at FROM review_mark WHERE case_id = ? AND target_type = ? AND target_id = ?", (case_id, target_type, target_id)
    ).fetchone()
    if mark is None:
        return ""
    undo_sql = "kind, undone_version" if {"kind", "undone_version"} <= _history_columns(connection) else "'' AS kind, NULL AS undone_version"
    below: int | None = None
    known = False
    for row in connection.execute(
        f"SELECT version, changed_at, changed_fields_json, previous_json, current_json, {undo_sql} FROM review_mark_history "
        "WHERE case_id = ? AND target_type = ? AND target_id = ? ORDER BY version DESC", (case_id, target_type, target_id),
    ):
        known = True
        version = int(row[0])
        if below is not None and version >= below:
            continue
        if row[5] == UNDO_KIND and row[6] is not None and int(row[6]) < version:
            below = int(row[6])
            continue
        snapshot = json.loads(row[4] or "{}")
        if row[5] == "carry":
            return str((snapshot.get("carried_from") or {}).get("status_at") or mark[1])
        if snapshot.get(REPEATED_KEY) or _sets_verdict(str(row[2] or ""), str(row[3] or ""), str(row[4] or "")):
            return str(row[1])
    return str(mark[1] if known else mark[0] or mark[1])
