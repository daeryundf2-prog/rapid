"""The ``audit_event`` row written next to a case DB change."""

from __future__ import annotations

import sqlite3


def insert_audit_event(
    connection: sqlite3.Connection,
    *,
    citation_id: str,
    case_id: str,
    actor: str,
    action: str,
    target_type: str,
    target_id: str,
    timestamp: str,
    params_json: str,
    result: str = "ok",
    error: str = "",
    tool_name: str = "rapidtriage",
    tool_version: str = "",
) -> None:
    connection.execute(
        """
        INSERT INTO audit_event (
            citation_id, case_id, actor, action, target_type, target_id,
            timestamp, tool_name, tool_version, params_json, result, error
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            citation_id,
            case_id,
            actor,
            action,
            target_type,
            target_id,
            timestamp,
            tool_name,
            tool_version,
            params_json,
            result,
            error,
        ),
    )
