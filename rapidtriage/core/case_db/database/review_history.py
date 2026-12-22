"""Review-mark history rows and the one-mark-per-target migration."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping

from ..base import now_iso
from ..review import normalize_tags, review_mark_to_dict
from ..review_schema import (
    apply_review_schema,
    mark_tag_names,
    migrate_string_tags,
    tag_names_for_ids,
)
from ..schema import register_schema_extension
from .citations import next_citation_id_for_connection


def insert_review_history(
    connection: sqlite3.Connection,
    *,
    case_id: str,
    review_citation_id: str,
    target_type: str,
    target_id: str,
    previous_review: Mapping[str, object],
    current_review: Mapping[str, object],
    actor: str,
    changed_at: str,
    undo: Mapping[str, object] | None = None,
    kind: str = "",
) -> None:
    """Append the mark's next history version; ``undo`` (``review_undo.undo_detail``) marks a Z write."""
    row = connection.execute(
        """
        SELECT COALESCE(MAX(version), 0) AS version
        FROM review_mark_history
        WHERE case_id = ? AND target_type = ? AND target_id = ?
        """,
        (case_id, target_type, target_id),
    ).fetchone()
    version = int(row["version"] or 0) + 1 if row is not None else 1
    changed_fields = review_changed_fields(previous_review, current_review)
    values = (
        case_id,
        review_citation_id,
        target_type,
        target_id,
        version,
        changed_at,
        actor,
        json.dumps(changed_fields, ensure_ascii=False, sort_keys=True),
        json.dumps(previous_review, ensure_ascii=False, sort_keys=True),
        json.dumps(current_review, ensure_ascii=False, sort_keys=True),
    )
    columns = (
        "case_id, review_citation_id, target_type, target_id, version, "
        "changed_at, actor, changed_fields_json, previous_json, current_json"
    )
    if kind:
        columns += ", kind"
        values = (*values, kind)
    elif undo:
        columns += ", kind, undone_version, undone_reviewer, restored_version, restored_reviewer, restored_at"
        values = (
            *values,
            str(undo["kind"]),
            undo["undone_version"],
            str(undo["undone_reviewer"]),
            undo["restored_version"],
            str(undo["restored_reviewer"]),
            str(undo["restored_at"]),
        )
    connection.execute(
        f"INSERT INTO review_mark_history ({columns}) VALUES ({', '.join('?' * len(values))})",
        values,
    )


def review_changed_fields(previous_review: Mapping[str, object], current_review: Mapping[str, object]) -> list[str]:
    tracked = (
        "status",
        "verification_status",
        "tags",
        "note",
        "include_in_report",
        "reviewer",
        "assignee",
        "priority",
        "due_at",
        "source_citation_package",
    )
    return [
        field
        for field in tracked
        if previous_review.get(field) != current_review.get(field)
    ]


REVIEW_MARK_TARGET_INDEX = "idx_review_mark_case_target"
REVIEW_MARK_MERGE_ACTOR = "rapidtriage-migration"


def _review_mark_target_index_is_unique(connection: sqlite3.Connection) -> bool:
    row = connection.execute(
        "SELECT \"unique\" FROM pragma_index_list('review_mark') WHERE name = ?", (REVIEW_MARK_TARGET_INDEX,)
    ).fetchone()
    return row is not None and bool(row[0])


def ensure_unique_review_mark_targets(connection: sqlite3.Connection) -> None:
    """One review mark per (case, target): merge legacy duplicates, then make the index UNIQUE (R4).

    Schema extension, a no-op once the index is unique. Without an open caller
    transaction it runs under its own ``BEGIN IMMEDIATE``, so two connections
    opening an old DB at once do not merge the same duplicates twice.
    """
    if _review_mark_target_index_is_unique(connection):
        return
    own_transaction = not connection.in_transaction
    if own_transaction:
        connection.execute("BEGIN IMMEDIATE")
    try:
        if not _review_mark_target_index_is_unique(connection):
            merge_duplicate_review_marks(connection)
            connection.execute(f"DROP INDEX IF EXISTS {REVIEW_MARK_TARGET_INDEX}")
            connection.execute(
                f"CREATE UNIQUE INDEX {REVIEW_MARK_TARGET_INDEX} ON review_mark(case_id, target_type, target_id)"
            )
    except BaseException:
        if own_transaction:
            connection.rollback()
        raise
    if own_transaction:
        connection.commit()


def merge_duplicate_review_marks(connection: sqlite3.Connection) -> int:
    """Merge every target's extra review marks into its first one; returns the removed row count.

    The first mark (lowest id) keeps its citation id; status, note, reviewer,
    tags and the other fields come from the most recently updated mark. After
    a race every later edit went to the first mark only, so the other marks
    hold stale state: a union of their tags would bring back tags an examiner
    removed. Tags are taken by id (``tag_ids_json``, the canonical link) and
    limited to live ``case_tag`` rows, so the merge never creates a tag or
    revives a deleted one. The removed marks' history stays in the append-only
    ``review_mark_history``; a ``review.duplicates-merged`` audit event per
    target names the removed citation ids, the kept tags and the dropped ones.
    """
    groups = connection.execute(
        "SELECT case_id, target_type, target_id FROM review_mark "
        "GROUP BY case_id, target_type, target_id HAVING COUNT(*) > 1"
    ).fetchall()
    if not groups:
        return 0
    # Tag ids for every mark: a DB from before tag ids gets them from its string tags first.
    apply_review_schema(connection)
    migrate_string_tags(connection)
    timestamp = now_iso()
    removed_count = 0
    for case_id, target_type, target_id in groups:
        rows = connection.execute(
            "SELECT * FROM review_mark WHERE case_id = ? AND target_type = ? AND target_id = ? ORDER BY id",
            (case_id, target_type, target_id),
        ).fetchall()
        kept, extra = rows[0], rows[1:]
        newest = max(rows, key=lambda row: (str(row["updated_at"]), int(row["id"])))
        tag_ids = _live_tag_ids(connection, case_id, newest["tag_ids_json"])
        tags = tag_names_for_ids(connection, tag_ids)
        kept_names = {tag.casefold() for tag in tags}
        dropped_tags = [
            tag
            for tag in normalize_tags(tag for row in rows for tag in mark_tag_names(row["tags_json"]))
            if tag.casefold() not in kept_names
        ]
        connection.execute(
            """
            UPDATE review_mark
            SET status = ?, verification_status = ?, tags_json = ?, tag_ids_json = ?, note = ?, include_in_report = ?,
                reviewer = ?, assignee = ?, priority = ?, due_at = ?, source_citation_package_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                newest["status"],
                newest["verification_status"],
                json.dumps(tags, ensure_ascii=False),
                json.dumps(tag_ids),
                newest["note"],
                newest["include_in_report"],
                newest["reviewer"],
                newest["assignee"],
                newest["priority"],
                newest["due_at"],
                newest["source_citation_package_json"],
                newest["updated_at"],
                int(kept["id"]),
            ),
        )
        connection.executemany("DELETE FROM review_mark WHERE id = ?", [(int(row["id"]),) for row in extra])
        citation_id = str(kept["citation_id"])
        removed = [str(row["citation_id"]) for row in extra]
        merged = connection.execute("SELECT * FROM review_mark WHERE id = ?", (int(kept["id"]),)).fetchone()
        insert_review_history(
            connection,
            case_id=case_id,
            review_citation_id=citation_id,
            target_type=target_type,
            target_id=target_id,
            previous_review=review_mark_to_dict(kept),
            current_review=review_mark_to_dict(merged),
            actor=REVIEW_MARK_MERGE_ACTOR,
            changed_at=timestamp,
        )
        connection.execute(
            """
            INSERT INTO audit_event (
                citation_id, case_id, actor, action, target_type, target_id,
                timestamp, tool_name, tool_version, params_json, result, error
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_citation_id_for_connection(connection, case_id, "audit"),
                case_id,
                REVIEW_MARK_MERGE_ACTOR,
                "review.duplicates-merged",
                target_type,
                target_id,
                timestamp,
                "rapidtriage",
                "",
                json.dumps(
                    {
                        "dropped_tags": dropped_tags,
                        "kept_citation_id": citation_id,
                        "removed_citation_ids": removed,
                        "tags": tags,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                "ok",
                "",
            ),
        )
        removed_count += len(extra)
    return removed_count


def _live_tag_ids(connection: sqlite3.Connection, case_id: str, raw_tag_ids: object) -> list[int]:
    """Ids in a mark's ``tag_ids_json`` that are live ``case_tag`` rows of the case, in mark order."""
    rows = connection.execute(
        "SELECT j.value FROM json_each(CASE WHEN json_valid(?1) THEN ?1 ELSE '[]' END) AS j "
        "JOIN case_tag ON case_tag.id = j.value AND case_tag.case_id = ?2 AND case_tag.deleted_at = '' "
        "WHERE j.type = 'integer' ORDER BY j.key",
        (str(raw_tag_ids or "[]"), case_id),
    ).fetchall()
    return list(dict.fromkeys(int(row[0]) for row in rows))


register_schema_extension(ensure_unique_review_mark_targets)
