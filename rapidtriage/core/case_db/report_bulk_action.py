"""Bulk report-inclusion writes ('관련 있음 N건 보고서에 포함') and their one-click undo.

A bulk write records every mark it wrote with the version it gave it. The undo takes back exactly
those marks, and only while every one of them is still at that version: a later write to any of
them (another examiner, or an undo already done) refuses the undo and nothing is written.

Each write is also logged (``report_bulk_action``: when, by whom, how many, undone when) so the
console can offer the undo of the last one after a reload (:func:`last_bulk_action`).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable

from ..case_json_store import ensure_case_json_commit_table
from .base import CaseDatabaseError
from .schema import register_schema_extension

__all__ = [
    "BulkActionChangedError",
    "bulk_action_marks",
    "bulk_action_marks_changed",
    "ensure_report_bulk_action_table",
    "last_bulk_action",
    "mark_bulk_action_undone",
    "record_bulk_action",
    "record_bulk_action_marks",
]


class BulkActionChangedError(CaseDatabaseError):
    """Items a bulk report-inclusion write changed were written again since; its undo wrote nothing."""

    def __init__(self, changed: int) -> None:
        self.changed = changed
        super().__init__(
            f"일괄 포함한 항목 중 {changed}건이 그 뒤 다시 바뀌어(이미 되돌렸거나 다른 판정이 저장됨) 아무것도 "
            "되돌리지 않았습니다. 검토 보드에서 하나씩 확인하세요."
        )


_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS report_bulk_action_mark (
    action_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    PRIMARY KEY (action_id, target_type, target_id)
) WITHOUT ROWID
"""


_LOG_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS report_bulk_action (
    id INTEGER PRIMARY KEY,
    action_id TEXT NOT NULL UNIQUE,
    case_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    reviewer TEXT NOT NULL DEFAULT '',
    marks INTEGER NOT NULL DEFAULT 0,
    undone_at TEXT
)
"""


def ensure_report_bulk_action_table(connection: sqlite3.Connection) -> None:
    """The marks each bulk report-inclusion write wrote (with the version it gave each), and the write log."""
    connection.execute(_TABLE_SQL)
    connection.execute(_LOG_TABLE_SQL)
    connection.execute("CREATE INDEX IF NOT EXISTS idx_report_bulk_action_case ON report_bulk_action(case_id, id)")


register_schema_extension(ensure_report_bulk_action_table)
register_schema_extension(ensure_case_json_commit_table)


def record_bulk_action(
    connection: sqlite3.Connection, case_id: str, action_id: str, *, created_at: str, reviewer: str | None, marks: int
) -> None:
    """Log bulk write ``action_id`` (also one that wrote no mark: its bookmarks are still undoable)."""
    connection.execute(
        "INSERT INTO report_bulk_action (action_id, case_id, created_at, reviewer, marks) VALUES (?, ?, ?, ?, ?)",
        (action_id, case_id, created_at, reviewer or "", marks),
    )


def mark_bulk_action_undone(
    connection: sqlite3.Connection, case_id: str, action_id: str, *, undone_at: str, marks: int
) -> None:
    """Log the undo of ``action_id``; a write from before the log that undid ``marks`` > 0 gets its row here."""
    updated = connection.execute(
        "UPDATE report_bulk_action SET undone_at = ? WHERE case_id = ? AND action_id = ?",
        (undone_at, case_id, action_id),
    ).rowcount
    if not updated and marks:
        connection.execute(
            "INSERT INTO report_bulk_action (action_id, case_id, created_at, marks, undone_at) VALUES (?, ?, ?, ?, ?)",
            (action_id, case_id, undone_at, marks, undone_at),
        )


def last_bulk_action(connection: sqlite3.Connection, case_id: str) -> dict[str, object] | None:
    """The case's newest bulk write while it is not undone: ``action_id``, ``created_at``, ``reviewer``,
    ``marks`` (its marks still at the version it gave them) and ``changed`` (its marks written since)."""
    row = connection.execute(
        "SELECT action_id, created_at, reviewer, undone_at FROM report_bulk_action WHERE case_id = ? "
        "ORDER BY id DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    if row is None or row[3] is not None:
        return None
    action_id = str(row[0])
    changed = bulk_action_marks_changed(connection, case_id, action_id)
    total = connection.execute(
        "SELECT COUNT(*) FROM report_bulk_action_mark WHERE case_id = ? AND action_id = ?", (case_id, action_id)
    ).fetchone()
    return {
        "action_id": action_id,
        "created_at": str(row[1]),
        "reviewer": str(row[2] or ""),
        "marks": int(total[0] or 0) - changed,
        "changed": changed,
    }


def record_bulk_action_marks(
    connection: sqlite3.Connection, case_id: str, action_id: str, written: Iterable[tuple[str, str, int]]
) -> None:
    """Remember ``(target_type, target_id, version)`` of every mark bulk write ``action_id`` wrote."""
    connection.executemany(
        "INSERT INTO report_bulk_action_mark (action_id, case_id, target_type, target_id, version) VALUES (?, ?, ?, ?, ?)",
        ((action_id, case_id, target_type, target_id, version) for target_type, target_id, version in written),
    )


def bulk_action_marks(connection: sqlite3.Connection, case_id: str, action_id: str) -> list[dict[str, str]]:
    """The ``{target_type, target_id}`` targets bulk write ``action_id`` wrote."""
    return [
        {"target_type": str(row[0]), "target_id": str(row[1])}
        for row in connection.execute(
            "SELECT target_type, target_id FROM report_bulk_action_mark WHERE case_id = ? AND action_id = ?",
            (case_id, action_id),
        )
    ]


def bulk_action_marks_changed(connection: sqlite3.Connection, case_id: str, action_id: str) -> int:
    """How many marks of bulk write ``action_id`` were written again since (their version moved on)."""
    row = connection.execute(
        "SELECT COUNT(*) FROM report_bulk_action_mark a WHERE a.case_id = ? AND a.action_id = ? AND a.version != "
        "(SELECT COALESCE(MAX(h.version), 0) FROM review_mark_history h WHERE h.case_id = a.case_id "
        "AND h.target_type = a.target_type AND h.target_id = a.target_id)",
        (case_id, action_id),
    ).fetchone()
    return int(row[0] or 0)
