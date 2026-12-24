"""Review-mark writes: every target of one review inside the caller's write transaction."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import asdict

from ...evidence_text import json_text
from ..audit_events import insert_audit_event
from ..base import (
    CaseDatabaseError,
    now_iso,
)
from ..citations import next_citation_id_for_connection
from ..constants import (
    REVIEW_TARGET_TYPES,
)
from ..review import (
    normalize_review_priority,
    normalize_review_status,
    normalize_source_citation_package,
    normalize_tags,
    normalize_verification_status,
    review_mark_to_dict,
    review_target_exists,
    source_citation_package_hash,
)
from ..review_conflict import (
    ReviewConflictError,
    mark_version,
    review_conflicts,
)
from ..review_schema import (
    normalize_tag_name,
    storable_tag_name,
    sync_review_mark_tag_ids,
    tag_names_for_ids,
)
from ..review_undo import UNDO_OF_VERSION_KEY, check_undo_versions, undo_detail
from ..review_verdict import CarriedReviewOrigin, verdict_changed
from .review_history import insert_review_history

_NO_REVIEW: dict[str, object] = {
    "status": "unreviewed",
    "verification_status": "unverified",
    "tags": [],
    "note": "",
    "include_in_report": False,
    "reviewer": "",
    "assignee": "",
    "priority": "normal",
    "due_at": "",
    "source_citation_package": {},
}


def write_review_marks(
    connection: sqlite3.Connection,
    normalized_case_id: str,
    targets: list[dict[str, object]],
    *,
    status: str | None,
    verification_status: str | None,
    tags: Iterable[str] | None,
    add_tags: Iterable[str] | None,
    note: str | None,
    include_in_report: bool | None,
    reviewer: str | None,
    assignee: str | None,
    priority: str | None,
    due_at: str | None,
    source_citation_package: Mapping[str, object] | None = None,
    carry_origin: CarriedReviewOrigin | None = None,
    clear_omitted_tags: bool = False,
) -> list[dict[str, object]]:
    """Every target's mark inside the caller's write transaction; all-or-nothing on a conflict.

    Every ``expected_updated_at`` is checked before the first write, so a conflict
    on any target writes nothing (the transaction rolls back on the raise). Omitted
    ``tags`` keep each mark's tags, or clear them with ``clear_omitted_tags`` (never on
    an undo target: it stores the tags it had before the undone version).
    """
    if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (normalized_case_id,)).fetchone() is None:
        raise CaseDatabaseError(f"case not found: {normalized_case_id}")
    status = normalize_review_status(status) if status is not None else None
    if verification_status is not None:
        verification_status = normalize_verification_status(verification_status)
    add_tags = normalize_tags(add_tags or [])
    tags = normalize_tags(tags) if tags is not None else None
    if carry_origin and tags is not None:
        # WHY: a replay copies the examiner's old marks; a tag too long for a case_tag row is shortened as the
        # schema migration does, not a reason to leave the verdict behind.
        tags = normalize_tags(storable_tag_name(tag) for tag in tags)
    # WHY: a tag no case_tag row can hold (over 60 characters, control characters) was dropped without a word while
    # the verdict was saved; refuse it before anything is written.
    for tag in (*add_tags, *(tags or ())):
        normalize_tag_name(tag)
    conflicts = review_conflicts(connection, normalized_case_id, targets)
    if conflicts:
        raise ReviewConflictError(conflicts)
    # Z writes undo only the mark's current version (re-review P3-D1) and put back exactly the
    # state before it (audit 2026-11-29 #2): else 422, nothing written. ``restores`` holds the
    # exact prior values each undo target stores.
    restores = check_undo_versions(
        connection,
        normalized_case_id,
        targets,
        {
            "status": status,
            "include_in_report": include_in_report,
            "verification_status": verification_status,
            "note": note,
            "tags": tags,
            "add_tags": add_tags,
        },
    )
    requested = {
        "status": status,
        "verification_status": verification_status,
        "tags": tags,
        "note": note,
        "include_in_report": include_in_report,
        "reviewer": reviewer,
        "assignee": assignee,
        "priority": priority,
        "due_at": due_at,
        "source_citation_package": source_citation_package,
    }
    cleared = {**requested, "tags": []} if clear_omitted_tags and tags is None else requested
    marks: list[dict[str, object]] = []
    for target in targets:
        restore = restores.get((str(target["target_type"]), str(target["target_id"])))
        marks.append(
            _write_review_mark(
                connection,
                normalized_case_id,
                target,
                requested=cleared if restore is None else requested,
                add_tags=add_tags,
                restore=restore or {},
                carry_origin=carry_origin,
            )
        )
    return marks


def _write_review_mark(
    connection: sqlite3.Connection,
    case_id: str,
    target: Mapping[str, object],
    *,
    requested: Mapping[str, object],
    add_tags: list[str],
    restore: Mapping[str, object],
    carry_origin: CarriedReviewOrigin | None,
) -> dict[str, object]:
    """One target's mark with its tag ids, history version and audit event."""
    target_type = str(target["target_type"])
    target_id = str(target["target_id"])
    timestamp = now_iso()
    if target_type not in REVIEW_TARGET_TYPES:
        raise CaseDatabaseError(
            f"unsupported review target type {target_type!r}; expected one of: {', '.join(REVIEW_TARGET_TYPES)}"
        )
    if not review_target_exists(connection, case_id, target_type, target_id):
        raise CaseDatabaseError(
            f"review target not found: {target_type}:{target_id} in case {case_id}; "
            "run 'rapidtriage case-search' to find the exact target id before marking a review"
        )
    existing = connection.execute(
        """
        SELECT * FROM review_mark
        WHERE case_id = ? AND target_type = ? AND target_id = ?
        LIMIT 1
        """,
        (case_id, target_type, target_id),
    ).fetchone()
    previous_review = review_mark_to_dict(existing) if existing is not None else {}
    previous_version = mark_version(connection, case_id, target_type, target_id)
    effective = _effective_review(previous_review, requested, add_tags=add_tags, restore=restore)
    # P2-1: who set the verdict (status) and when, apart from the last writer of any field.
    actor = "rapidtriage-replay" if carry_origin else effective["reviewer"] or "local-user"
    if carry_origin:
        status_by, status_at = carry_origin.status_by, carry_origin.status_at
    elif verdict_changed(previous_review, effective["status"]):
        status_by, status_at = actor, timestamp
    elif existing is not None:
        status_by, status_at = str(existing["status_by"] or ""), str(existing["status_at"] or "")
    else:
        status_by, status_at = "", ""
    citation_id = _store_review_mark(
        connection,
        case_id,
        target_type,
        target_id,
        existing,
        effective,
        timestamp=timestamp,
        status_by=status_by,
        status_at=status_at,
    )
    # Review tags (AXIOM E3): the canonical case_tag ids; tags_json keeps the canonical names.
    mark_tag_ids = sync_review_mark_tag_ids(connection, case_id, citation_id, effective["tags"], actor=actor)
    effective["tags"] = tag_names_for_ids(connection, mark_tag_ids)
    package_hash = source_citation_package_hash(effective["source_citation_package"])
    current_review = {
        "citation_id": citation_id,
        "case_id": case_id,
        "target_type": target_type,
        "target_id": target_id,
        **effective,
        "source_citation_package_hash": package_hash,
        "updated_at": timestamp,
    }
    if carry_origin:
        current_review["carried_from"] = asdict(carry_origin)
    insert_review_history(
        connection,
        case_id=case_id,
        review_citation_id=citation_id,
        target_type=target_type,
        target_id=target_id,
        previous_review=previous_review,
        current_review=current_review,
        actor=actor,
        changed_at=timestamp,
        kind="carry" if carry_origin else "",
        # A Z write names the verdict version it undoes (re-review P2).
        undo=undo_detail(connection, case_id, target_type, target_id, target.get(UNDO_OF_VERSION_KEY)),
    )
    insert_audit_event(
        connection,
        citation_id=next_citation_id_for_connection(connection, case_id, "audit"),
        case_id=case_id,
        actor=actor,
        action="review.carried" if carry_origin else "review.marked",
        target_type=target_type,
        target_id=target_id,
        timestamp=timestamp,
        params_json=json_text(
            {
                "status": effective["status"],
                "verification_status": effective["verification_status"],
                "tags": effective["tags"],
                "include_in_report": effective["include_in_report"],
                "assignee": effective["assignee"],
                "priority": effective["priority"],
                "due_at": effective["due_at"],
                "source_citation_package_hash": package_hash,
                "source_citation_package_attached": bool(effective["source_citation_package"]),
            },
            sort_keys=True,
        ),
    )
    row = connection.execute(
        "SELECT * FROM review_mark WHERE case_id = ? AND target_type = ? AND target_id = ? LIMIT 1",
        (case_id, target_type, target_id),
    ).fetchone()
    mark = review_mark_to_dict(row)
    # F14 / P3-1: the version token this write stored and the one it replaced (0 = none).
    mark.update(
        status_by=str(row["status_by"] or ""),
        status_at=str(row["status_at"] or ""),
        version=mark_version(connection, case_id, target_type, target_id),
        previous_version=previous_version,
    )
    return mark


def _effective_review(
    previous_review: Mapping[str, object],
    requested: Mapping[str, object],
    *,
    add_tags: list[str],
    restore: Mapping[str, object],
) -> dict[str, object]:
    """The fields the mark stores: an undo's restored value, else the requested one, else the stored one."""

    def value(field: str) -> object:
        if requested[field] is not None:
            return requested[field]
        return previous_review.get(field, _NO_REVIEW[field])

    return {
        "status": str(restore.get("status", value("status"))),
        "verification_status": str(restore.get("verification_status", value("verification_status"))),
        "tags": normalize_tags([*restore.get("tags", value("tags")), *add_tags]),
        "note": str(restore.get("note", value("note"))),
        "include_in_report": bool(restore.get("include_in_report", value("include_in_report"))),
        "reviewer": str(value("reviewer")),
        "assignee": str(value("assignee")),
        "priority": normalize_review_priority(str(value("priority"))),
        "due_at": str(value("due_at")),
        "source_citation_package": normalize_source_citation_package(value("source_citation_package")),
    }


def _store_review_mark(
    connection: sqlite3.Connection,
    case_id: str,
    target_type: str,
    target_id: str,
    existing: sqlite3.Row | None,
    effective: Mapping[str, object],
    *,
    timestamp: str,
    status_by: str,
    status_at: str,
) -> str:
    """Insert or update the ``review_mark`` row; returns its citation id."""
    fields = (
        effective["status"],
        effective["verification_status"],
        json_text(effective["tags"]),
        effective["note"],
        1 if effective["include_in_report"] else 0,
        effective["reviewer"],
        effective["assignee"],
        effective["priority"],
        effective["due_at"],
        json_text(effective["source_citation_package"], sort_keys=True),
    )
    if existing is None:
        citation_id = next_citation_id_for_connection(connection, case_id, "review")
        connection.execute(
            """
            INSERT INTO review_mark (
                citation_id, case_id, target_type, target_id, status,
                verification_status, tags_json, note, include_in_report,
                reviewer, assignee, priority, due_at, source_citation_package_json,
                created_at, updated_at, status_by, status_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (citation_id, case_id, target_type, target_id, *fields, timestamp, timestamp, status_by, status_at),
        )
        return citation_id
    connection.execute(
        """
        UPDATE review_mark
        SET status = ?, verification_status = ?, tags_json = ?, note = ?,
            include_in_report = ?, reviewer = ?, assignee = ?, priority = ?,
            due_at = ?, source_citation_package_json = ?, updated_at = ?,
            status_by = ?, status_at = ?
        WHERE id = ?
        """,
        (*fields, timestamp, status_by, status_at, existing["id"]),
    )
    return str(existing["citation_id"])
