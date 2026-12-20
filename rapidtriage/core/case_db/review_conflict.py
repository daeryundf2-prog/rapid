"""Optimistic concurrency of review marks (design review F14).

Every mark has a version token: its newest ``review_mark_history`` version (a
per-target counter every write bumps inside the write transaction), or ``0``
when the target was never marked. The token is monotonic across every persisted
change: a cleared mark, or one that only carries an assignment / priority / due
date, keeps the version of its last write (audit 2026-11-29 #6/#8). Whether the
review board lists the mark is a separate flag (``exists``, ``ACTIVE_MARK_SQL``).
A console write may carry, per target, the token of the mark the examiner saw
(``expected_version``; ``0`` = "I saw no mark"). When the stored mark changed since, the write is refused with
the current mark and what changed, instead of silently overwriting another
examiner's decision. A batch is all-or-nothing: every expectation is checked
inside the write transaction before anything is written. Writes without an
expectation behave as before.

``expected_updated_at`` (the mark's ``updated_at`` text, ``""`` = never marked) is
still accepted from older clients; the counter is preferred because two writes
within one clock tick share an ``updated_at`` (review P3-1).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator, Mapping

from .base import CaseDatabaseError
from .review_verdict import verdict_select_sql

__all__ = [
    "ACTIVE_MARK_SQL",
    "EXPECTATION_KEYS",
    "EXPECTED_UPDATED_AT_KEY",
    "EXPECTED_VERSION_KEY",
    "RelevantCountChangedError",
    "ReviewConflictError",
    "history_versions",
    "mark_version",
    "review_conflicts",
    "stored_mark_states",
    "wanted_target_chunks",
]

# A mark toggled back to its defaults (status ``unreviewed``, no note/tags,
# not in the report, unverified) is "cleared": the row stays in ``review_mark``
# (``review_mark_history`` keeps the audit trail) but the review board and the
# review tallies leave it out.
ACTIVE_MARK_SQL = (
    "NOT (status = 'unreviewed' AND include_in_report = 0 AND COALESCE(note, '') = '' "
    "AND COALESCE(tags_json, '[]') IN ('[]', '') "
    "AND COALESCE(verification_status, 'unverified') IN ('unverified', ''))"
)

EXPECTED_VERSION_KEY = "expected_version"
EXPECTED_UPDATED_AT_KEY = "expected_updated_at"
# The keys a write target carries its expectation in (the version first).
EXPECTATION_KEYS = (EXPECTED_VERSION_KEY, EXPECTED_UPDATED_AT_KEY)
# Run-output locator keys echoed back in a conflict so the console finds its row.
_LOCATOR_KEYS = ("collection", "kind", "locator")
# History versions a conflict lists (newest first).
_CHANGES_LIMIT = 20


class ReviewConflictError(CaseDatabaseError):
    """The stored mark of one or more targets changed since the client read it; nothing was written."""

    def __init__(self, conflicts: list[dict[str, object]]) -> None:
        self.conflicts = conflicts
        super().__init__(
            f"다른 판정이 먼저 저장되어 아무것도 바꾸지 않았습니다(충돌 {len(conflicts)}건). "
            "현재 판정을 확인한 뒤 다시 저장하세요."
        )


class RelevantCountChangedError(CaseDatabaseError):
    """A bulk '관련 있음 → 보고서 포함' found a different number of marks than the examiner was shown."""

    def __init__(self, expected: int, current: int) -> None:
        self.expected = expected
        self.current = current
        super().__init__(
            f"관련 있음 중 보고서 미포함이 {expected}건에서 {current}건으로 바뀌어 아무것도 바꾸지 않았습니다. "
            "점검표를 다시 확인한 뒤 누르세요."
        )


def _expected_version(value: object) -> int:
    """An ``expected_version`` as sent (int or digit string); anything else is a 400."""
    if isinstance(value, bool):
        raise CaseDatabaseError("expected_version must be a non-negative integer")
    if isinstance(value, int) and value >= 0:
        return value
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    raise CaseDatabaseError("expected_version must be a non-negative integer")


# WHY: targets are bound as one JSON list per chunk, so no target count reaches SQLite's variable limit
# (999 on old builds, lowered on some); the chunk only bounds one statement's JSON text.
_TARGET_CHUNK = 5000
_WANTED_SQL = (
    "WITH wanted(target_type, target_id) AS (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') "
    "FROM json_each(?)) "
)


def wanted_target_chunks(targets: Iterable[tuple[str, str]]) -> Iterator[tuple[str, list[str]]]:
    """``WITH wanted(target_type, target_id) AS (...)`` and its one parameter (a JSON list), per target chunk."""
    pairs = list(dict.fromkeys(targets))
    for start in range(0, len(pairs), _TARGET_CHUNK):
        yield _WANTED_SQL, [json.dumps(pairs[start : start + _TARGET_CHUNK], ensure_ascii=False)]


def history_versions(
    connection: sqlite3.Connection, case_id: str, targets: Iterable[tuple[str, str]]
) -> dict[tuple[str, str], int]:
    """Each target's newest history version (its version token), read for these targets only, in chunks.

    WHY: the review board's pages and the conflict checks need the token of the marks they show or
    write, not of the whole case: one covering-index seek per listed target, after the page is cut.
    A target never written is not in the map.
    """
    versions: dict[tuple[str, str], int] = {}
    for wanted, params in wanted_target_chunks(targets):
        for target_type, target_id, version in connection.execute(
            f"{wanted}SELECT wanted.target_type, wanted.target_id, (SELECT MAX(h.version) FROM review_mark_history h "
            "WHERE h.case_id = ? AND h.target_type = wanted.target_type AND h.target_id = wanted.target_id) FROM wanted",
            (*params, case_id),
        ):
            if version is not None:
                versions[(str(target_type), str(target_id))] = int(version)
    return versions


def _mark_row(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT status, include_in_report, note, tags_json, reviewer, updated_at, "
        f"{verdict_select_sql(connection)}, {ACTIVE_MARK_SQL} AS active FROM review_mark "
        "WHERE case_id = ? AND target_type = ? AND target_id = ? LIMIT 1",
        (case_id, target_type, target_id),
    ).fetchone()


def mark_version(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> int:
    """The mark's version token: its newest history version (cleared or hidden marks too), ``0`` for no mark."""
    if _mark_row(connection, case_id, target_type, target_id) is None:
        return 0
    return history_versions(connection, case_id, [(target_type, target_id)]).get((target_type, target_id), 0)


def stored_mark_states(
    connection: sqlite3.Connection, case_id: str, targets: Iterable[tuple[str, str]]
) -> tuple[dict[tuple[str, str], dict[str, object]], dict[tuple[str, str], int]]:
    """Every target's stored mark (all columns) and newest history version, in target chunks (no query per target).

    A target without a mark is not in the first map; one never written is not in the second. A
    write's next history version is the second value plus one; :func:`mark_version` is it when the
    target has a mark, else ``0``.
    """
    pairs = list(dict.fromkeys(targets))
    marks: dict[tuple[str, str], dict[str, object]] = {}
    for wanted, params in wanted_target_chunks(pairs):
        cursor = connection.execute(
            f"{wanted}SELECT review_mark.* FROM wanted JOIN review_mark ON review_mark.case_id = ? "
            "AND review_mark.target_type = wanted.target_type AND review_mark.target_id = wanted.target_id",
            (*params, case_id),
        )
        columns = [str(column[0]) for column in cursor.description]
        for values in cursor:
            mark = dict(zip(columns, values))
            marks[(str(mark["target_type"]), str(mark["target_id"]))] = mark
    return marks, history_versions(connection, case_id, pairs)


def _current_mark(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> dict[str, object]:
    """The stored mark as a conflict shows it; ``version`` / ``expected_updated_at`` are what to send next."""
    row = _mark_row(connection, case_id, target_type, target_id)
    if row is None:
        return {
            "exists": False,
            "status": "unreviewed",
            "include_in_report": False,
            "note": "",
            "tags": [],
            "reviewer": "",
            "updated_at": "",
            "status_by": "",
            "status_at": "",
            "version": 0,
            EXPECTED_UPDATED_AT_KEY: "",
        }
    try:
        tags = json.loads(str(row["tags_json"] or "[]"))
    except json.JSONDecodeError:
        tags = []
    active = bool(row["active"])
    updated_at = str(row["updated_at"] or "")
    return {
        # A cleared or assignment-only mark is not on the board (``exists``), but its token stays the
        # version of its last write so a stale write still conflicts (audit 2026-11-29 #6/#8).
        "exists": active,
        "status": str(row["status"] or "unreviewed"),
        "include_in_report": bool(row["include_in_report"]),
        "note": str(row["note"] or ""),
        "tags": [str(tag) for tag in tags] if isinstance(tags, list) else [],
        "reviewer": str(row["reviewer"] or ""),
        "updated_at": updated_at,
        "status_by": str(row["status_by"] or ""),
        "status_at": str(row["status_at"] or ""),
        "version": history_versions(connection, case_id, [(target_type, target_id)]).get((target_type, target_id), 0),
        EXPECTED_UPDATED_AT_KEY: updated_at,
    }


def _changes_since(
    connection: sqlite3.Connection,
    case_id: str,
    target_type: str,
    target_id: str,
    after_version: int | None,
) -> list[dict[str, object]]:
    """History versions after ``after_version``, newest first: who, when, which fields (review P3-4).

    ``0`` ("no mark seen") lists every version (the newest ``_CHANGES_LIMIT``); ``None``
    (an ``expected_updated_at`` the history does not know) lists nothing.
    """
    if after_version is None:
        return []
    rows = connection.execute(
        "SELECT version, actor, changed_at, changed_fields_json FROM review_mark_history "
        "WHERE case_id = ? AND target_type = ? AND target_id = ? AND version > ? ORDER BY version DESC LIMIT ?",
        (case_id, target_type, target_id, after_version, _CHANGES_LIMIT),
    ).fetchall()
    changes: list[dict[str, object]] = []
    for row in rows:
        try:
            fields = json.loads(str(row["changed_fields_json"] or "[]"))
        except json.JSONDecodeError:
            fields = []
        changes.append(
            {
                "version": int(row["version"]),
                "actor": str(row["actor"] or ""),
                "changed_at": str(row["changed_at"] or ""),
                # Every write re-stamps ``reviewer``; it is who wrote, not what changed.
                "fields": [str(field) for field in fields if field != "reviewer"] if isinstance(fields, list) else [],
            }
        )
    return changes


def _version_at(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str, at: str) -> int | None:
    """The history version an old client's ``expected_updated_at`` names (``""`` = no mark = 0)."""
    if not at:
        return 0
    row = connection.execute(
        "SELECT MAX(version) FROM review_mark_history WHERE case_id = ? AND target_type = ? AND target_id = ? "
        "AND changed_at = ?",
        (case_id, target_type, target_id, at),
    ).fetchone()
    return int(row[0]) if row is not None and row[0] is not None else None


def review_conflicts(
    connection: sqlite3.Connection,
    case_id: str,
    targets: Iterable[Mapping[str, object]],
) -> list[dict[str, object]]:
    """Targets whose expectation no longer matches the stored mark (targets without one never conflict).

    ``expected_version`` is compared with the version token; without it, ``expected_updated_at``
    with the mark's ``updated_at`` (older clients).
    """
    conflicts: list[dict[str, object]] = []
    for target in targets:
        raw_version = target.get(EXPECTED_VERSION_KEY)
        expected_at = target.get(EXPECTED_UPDATED_AT_KEY)
        if raw_version is None and expected_at is None:
            continue
        target_type = str(target.get("target_type") or "")
        target_id = str(target.get("target_id") or "")
        current = _current_mark(connection, case_id, target_type, target_id)
        conflict: dict[str, object] = {"target_type": target_type, "target_id": target_id}
        if raw_version is not None:
            expected_version = _expected_version(raw_version)
            if current["version"] == expected_version:
                continue
            conflict[EXPECTED_VERSION_KEY] = expected_version
            seen: int | None = expected_version
        else:
            if current[EXPECTED_UPDATED_AT_KEY] == str(expected_at):
                continue
            conflict[EXPECTED_UPDATED_AT_KEY] = str(expected_at)
            seen = _version_at(connection, case_id, target_type, target_id, str(expected_at))
        current["changes"] = _changes_since(connection, case_id, target_type, target_id, seen)
        conflict["current"] = current
        for key in _LOCATOR_KEYS:
            if target.get(key) is not None:
                conflict[key] = str(target[key])
        conflicts.append(conflict)
    return conflicts
