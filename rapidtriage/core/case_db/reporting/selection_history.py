"""Evidence-selection history: the stored versions of a review mark."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping

from ..helpers import parse_json_list, parse_json_object, stable_payload_sha256
from ..review_undo import UNDO_KIND


def load_review_history(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    target_type: str,
    target_id: str,
) -> list[dict[str, object]]:
    rows = connection.execute(
        """
        SELECT *
        FROM review_mark_history
        WHERE case_id = ? AND target_type = ? AND target_id = ?
        ORDER BY version ASC, id ASC
        """,
        (case_id, target_type, target_id),
    ).fetchall()
    history = []
    for row in rows:
        history_row = {
            "version": int(row["version"]),
            "review_citation_id": str(row["review_citation_id"]),
            "target_type": str(row["target_type"] or ""),
            "target_id": str(row["target_id"] or ""),
            "changed_at": str(row["changed_at"]),
            "actor": str(row["actor"] or ""),
            "changed_fields": parse_json_list(row["changed_fields_json"]),
            "previous": parse_json_object(row["previous_json"]),
            "current": parse_json_object(row["current_json"]),
            "history_status": "immutable-version-row",
            **_write_kind(row),
        }
        history_row["history_viewer_locator"] = evidence_history_viewer_locator(history_row)
        history_row["row_hash"] = evidence_history_row_hash(history_row)
        history.append(history_row)
    return history


def _write_kind(row: sqlite3.Row) -> dict[str, object]:
    """How a version came about when it is no ordinary edit: an undo with what it took back, or a replay carry."""
    kind = str(row["kind"] or "") if "kind" in row.keys() else ""
    if not kind:
        return {}
    if kind != UNDO_KIND:
        return {"change_kind": kind}
    fields = ("undone_version", "undone_reviewer", "restored_version", "restored_reviewer", "restored_at")
    return {"change_kind": kind, "undo": {field: row[field] for field in fields}}


def evidence_history_viewer_locator(history_row: Mapping[str, object]) -> dict[str, object]:
    return {
        "viewer": "evidence-selection-history",
        "open_action": "open-review-history-row",
        "review_citation_id": str(history_row.get("review_citation_id") or ""),
        "target_type": str(history_row.get("target_type") or ""),
        "target_id": str(history_row.get("target_id") or ""),
        "version": history_row.get("version"),
    }


def evidence_history_row_hash(history_row: Mapping[str, object]) -> str:
    payload = {
        "version": history_row.get("version"),
        "review_citation_id": str(history_row.get("review_citation_id") or ""),
        "target_type": str(history_row.get("target_type") or ""),
        "target_id": str(history_row.get("target_id") or ""),
        "changed_at": str(history_row.get("changed_at") or ""),
        "actor": str(history_row.get("actor") or ""),
        "changed_fields": list(history_row.get("changed_fields") or []),
        "previous": history_row.get("previous") or {},
        "current": history_row.get("current") or {},
        **{key: history_row[key] for key in ("change_kind", "undo") if key in history_row},
    }
    return stable_payload_sha256(payload)
