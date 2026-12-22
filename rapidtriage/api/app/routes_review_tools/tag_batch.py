"""Review batches that add and remove tags by id."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import HTTPException

from ....core.case_db import (
    CaseDatabase,
    CaseDatabaseError,
    ReviewConflictError,
    apply_tag_ids,
    mark_version,
    review_conflicts,
    write_pending_mark_memory,
)
from ..helpers import resolve_request_reviewer
from ..run_review import review_conflict_http_error
from .case_database import review_tool_http_error

# Fields a ``tag_ids`` batch cannot carry (they belong to a status / tag-name batch).
# ``assignee`` / ``priority`` / ``due_at`` are applied with the tags (apply_tag_ids).
TAG_BATCH_EXCLUSIVE_FIELDS = ("status", "verification_status", "tags", "add_tags", "note", "include_in_report")


def check_tag_batch_fields(present: Callable[[str], object]) -> None:
    """A ``tag_ids`` batch carrying a status / tag-name batch field (``present(name)`` not None) is a 422."""
    mixed = [name for name in TAG_BATCH_EXCLUSIVE_FIELDS if present(name) is not None]
    if mixed:
        raise HTTPException(status_code=422, detail=f"tag_ids는 다른 표시({', '.join(mixed)})와 함께 보낼 수 없습니다")


def apply_review_tag_batch(database: CaseDatabase, request: Any, targets: list[dict[str, str]]) -> dict[str, object]:
    """``POST /api/case-db/review-batch`` with ``tag_ids`` / ``remove_tag_ids`` / ``propagate_by_hash``.

    One transaction: tags by id on the resolved targets, and with ``propagate_by_hash``
    on every file row of the same run (the case's newest evidence source when
    ``run_id`` is given) whose hash equals a target's. Above 10,000 rows nothing is
    applied and the refusal says why (422).
    """
    check_tag_batch_fields(lambda name: getattr(request, name, None))
    add_ids = [int(item) for item in request.tag_ids or []]
    remove_ids = [int(item) for item in request.remove_tag_ids or []]
    if request.propagate_by_hash and not add_ids:
        raise HTTPException(status_code=422, detail="같은 해시 행에 전파할 태그(tag_ids)를 고르세요")
    if not add_ids and not remove_ids:
        raise HTTPException(status_code=422, detail="적용할 태그(tag_ids 또는 remove_tag_ids)가 없습니다")
    case_id = request.case_id
    try:
        # Write lock before the first read: concurrent tag batches on one row keep every tag (R4).
        with database.write_transaction() as connection:
            if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (case_id,)).fetchone() is None:
                raise HTTPException(status_code=404, detail=f"케이스를 찾을 수 없습니다: {case_id}")
            evidence_source_id = None
            if request.run_id:
                row = connection.execute(
                    "SELECT id FROM evidence_source WHERE case_id = ? ORDER BY id DESC LIMIT 1", (case_id,)
                ).fetchone()
                evidence_source_id = int(row[0]) if row is not None else None
            # F14: a target whose mark changed since the client read it refuses the whole batch.
            conflicts = review_conflicts(connection, case_id, targets)
            if conflicts:
                raise ReviewConflictError(conflicts)
            previous = [mark_version(connection, case_id, t["target_type"], t["target_id"]) for t in targets]
            result = apply_tag_ids(
                connection,
                case_id,
                targets,
                add_ids=add_ids,
                remove_ids=remove_ids,
                actor=resolve_request_reviewer(request.reviewer) or "local-user",
                propagate_by_hash=bool(request.propagate_by_hash),
                evidence_source_id=evidence_source_id,
                assignee=getattr(request, "assignee", None),
                priority=getattr(request, "priority", None),
                due_at=getattr(request, "due_at", None),
            )
            # The requested targets' version tokens before and after (P3-2: the console records
            # its own tag write, so its next decision on the row does not conflict with itself).
            result["marks"] = [
                {
                    **{key: target[key] for key in ("target_type", "target_id", "collection", "kind", "locator") if key in target},
                    "previous_version": before,
                    "version": mark_version(connection, case_id, target["target_type"], target["target_id"]),
                }
                for target, before in zip(targets, previous, strict=True)
            ]
            # WHY: the action API's mark decision note shares the tags' SQLite transaction (case_memory).
            write_pending_mark_memory(connection, case_id, targets)
    except ReviewConflictError as exc:
        raise review_conflict_http_error(exc) from exc
    except CaseDatabaseError as exc:
        raise review_tool_http_error(exc) from exc
    result.update(database=str(database.path), run_id=request.run_id, updated_count=result["applied_count"])
    return result
