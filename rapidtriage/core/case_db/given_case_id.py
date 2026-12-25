"""The case ID a person gave, next to the normalized one the case database stores.

"CASE#1" and "CASE 1" are both stored as "CASE-1". A case made under an ID that was changed this way
records the given one in its audit trail, so an import under another ID is not filed into it.
"""

from __future__ import annotations

import json
import sqlite3

from .audit_events import insert_audit_event
from .base import CaseDatabaseError, normalize_identifier, now_iso
from .citations import next_citation_id_for_connection

CASE_ID_NORMALIZED_ACTION = "case.id-normalized"


def stored_case_id(connection: sqlite3.Connection, given: str, name: str | None = None) -> str:
    """The ID of the case ``given`` means, made or not; refused when another ID was given for the case stored under it.

    ``name``: the case name that came with ``given``, if any."""
    given = given.strip()
    normalized = normalize_identifier(given, fallback="case")
    case = connection.execute("SELECT name FROM case_record WHERE case_id = ?", (normalized,)).fetchone()
    if case is None:
        return normalized
    known_as = _given_case_id(connection, normalized)
    # WHY: provenance: joining the runs of "2026/1" and "2026-1" would mix the evidence of two cases. The stored ID is what
    # the case list shows, so it means this case unless another name comes with it (as in the case catalog).
    if known_as != given and (given != normalized or (name and name != case[0])):
        raise CaseDatabaseError(
            f"사건 번호 '{given}'는 이미 있는 사건 '{known_as}'({case[0]})와 같은 번호 '{normalized}'로 저장됩니다. "
            f"같은 사건이면 '{known_as}'로 쓰고, 다른 사건이면 구분되는 번호를 쓰세요."
        )
    return normalized


def record_given_case_id(connection: sqlite3.Connection, case_id: str, given: str) -> None:
    """Note in the audit trail of a new case that it was given as ``given``, when that is not its stored ID."""
    given = given.strip()
    if given == case_id:
        return
    insert_audit_event(
        connection,
        citation_id=next_citation_id_for_connection(connection, case_id, "audit"),
        case_id=case_id,
        actor="local-user",
        action=CASE_ID_NORMALIZED_ACTION,
        target_type="case",
        target_id=case_id,
        timestamp=now_iso(),
        params_json=json.dumps({"given_case_id": given}, ensure_ascii=True),
    )


def _given_case_id(connection: sqlite3.Connection, case_id: str) -> str:
    row = connection.execute(
        "SELECT params_json FROM audit_event WHERE case_id = ? AND action = ? ORDER BY id LIMIT 1", (case_id, CASE_ID_NORMALIZED_ACTION)
    ).fetchone()
    return str(json.loads(row[0])["given_case_id"]) if row is not None else case_id
