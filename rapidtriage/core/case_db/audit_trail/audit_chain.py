"""Audit event hash chain and the chain heads recorded by earlier exports and backups."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence

from ...evidence_text import json_text
from ..audit_events import insert_audit_event
from ..base import now_iso
from ..citations import next_citation_id_for_connection
from ..constants import AUDIT_HEAD_ACTION
from ..helpers import optional_int, parse_json_object, stable_payload_sha256

AUDIT_HEAD_MISMATCH_BLOCKER = "audit-recorded-head-mismatch"
# WHY: a head is comparable only with a digest of the same event encoding; change this with the fields of an event.
AUDIT_CHAIN_VERSION = "audit-hash-chain-v1"


def _audit_rows(connection: sqlite3.Connection, case_id: str) -> tuple[list[sqlite3.Row], list[sqlite3.Row]]:
    """The case's audit events in chain order, and apart from them the heads recorded so far."""
    rows = connection.execute(
        """
        SELECT id, citation_id, actor, action, target_type, target_id, timestamp,
               tool_name, tool_version, params_json, result, error
        FROM audit_event
        WHERE case_id = ?
        ORDER BY timestamp ASC, id ASC
        """,
        (case_id,),
    ).fetchall()
    return (
        [row for row in rows if row["action"] != AUDIT_HEAD_ACTION],
        [row for row in rows if row["action"] == AUDIT_HEAD_ACTION],
    )


def _chained_events(rows: Sequence[sqlite3.Row]) -> list[dict[str, object]]:
    events = []
    previous_hash = ""
    for row in rows:
        event = {
            "citation_id": str(row["citation_id"]),
            "actor": str(row["actor"] or ""),
            "action": str(row["action"] or ""),
            "target_type": str(row["target_type"] or ""),
            "target_id": str(row["target_id"] or ""),
            "timestamp": str(row["timestamp"] or ""),
            "tool_name": str(row["tool_name"] or ""),
            "tool_version": str(row["tool_version"] or ""),
            "params": parse_json_object(row["params_json"]),
            "result": str(row["result"] or ""),
            "error": str(row["error"] or ""),
            "previous_event_hash": previous_hash,
        }
        if not _is_json_object(row["params_json"]):
            # WHY: damaged parameters read as {}, so the stored text itself goes into the event and its digest.
            event["params_unreadable"] = str(row["params_json"])
        event_hash = stable_payload_sha256(event)
        event["event_hash"] = event_hash
        previous_hash = event_hash
        events.append(event)
    return events


def _check_recorded_heads(
    rows: Sequence[sqlite3.Row], events: Sequence[Mapping[str, object]], heads: Sequence[sqlite3.Row]
) -> list[dict[str, object]]:
    """Each recorded head against the chain of the events that were there when it was recorded."""
    ids = [int(row["id"]) for row in rows]
    in_order = ids == sorted(ids)
    checked = []
    for row in heads:
        recorded = parse_json_object(row["params_json"])
        last_id = optional_int(recorded.get("last_event_id")) or 0
        count = sum(1 for number in ids if number <= last_id)
        covered = events[:count] if in_order else _chained_events([item for item in rows if int(item["id"]) <= last_id])
        head_hash = str(covered[-1]["event_hash"]) if covered else ""
        checked.append(
            {
                "citation_id": str(row["citation_id"]),
                "recorded_at": str(row["timestamp"]),
                "reason": str(recorded.get("reason") or ""),
                "recorded_event_count": recorded.get("event_count"),
                "recorded_head_hash": recorded.get("head_hash"),
                "event_count": count,
                "head_hash": head_hash,
                "matches": recorded.get("head_hash") == head_hash and recorded.get("event_count") == count
                if recorded.get("chain_version") == AUDIT_CHAIN_VERSION
                else None,
            }
        )
    return checked


def record_audit_heads(connection: sqlite3.Connection, *, reason: str, case_id: str | None = None) -> list[dict[str, object]]:
    """Store the head of each case's audit chain as an audit event of its own; returns the heads.

    An unchanged chain keeps the head already recorded.
    """
    case_ids = [case_id] if case_id else [str(row[0]) for row in connection.execute("SELECT case_id FROM case_record ORDER BY case_id")]
    recorded = []
    for current in case_ids:
        rows, heads = _audit_rows(connection, current)
        if not rows:
            continue
        head = {
            "chain_version": AUDIT_CHAIN_VERSION,
            "event_count": len(rows),
            "head_hash": _chained_events(rows)[-1]["event_hash"],
            "last_event_id": max(int(row["id"]) for row in rows),
        }
        recorded.append({"case_id": current, **head})
        if any(head.items() <= parse_json_object(row["params_json"]).items() for row in heads):
            continue
        insert_audit_event(
            connection,
            citation_id=next_citation_id_for_connection(connection, current, "audit"),
            case_id=current,
            actor="rapidtriage",
            action=AUDIT_HEAD_ACTION,
            target_type="audit-chain",
            target_id=current,
            timestamp=now_iso(),
            params_json=json_text({**head, "reason": reason}, sort_keys=True),
        )
    return recorded


def build_audit_integrity_chain(connection: sqlite3.Connection, case_id: str) -> dict[str, object]:
    rows, heads = _audit_rows(connection, case_id)
    events = _chained_events(rows)
    previous_hash = str(events[-1]["event_hash"]) if events else ""
    recorded_heads = _check_recorded_heads(rows, events, heads)
    mismatched = [head for head in recorded_heads if head["matches"] is False]
    return {
        "status": "tamper-evident-export-chain",
        "summary": {
            "event_count": len(events),
            "head_hash": previous_hash,
            "recorded_head_count": len(recorded_heads),
            "recorded_head_mismatch_count": len(mismatched),
        },
        "events": events,
        "recorded_heads": recorded_heads,
        "blockers": [AUDIT_HEAD_MISMATCH_BLOCKER] if mismatched else [],
        "limitations": [
            "This hash chain is computed from the audit rows at export time, so on its own it always agrees with them.",
            "A mismatch in recorded_heads proves that an audit event recorded before that head was changed, added or removed "
            "after it. It does not show who did it, when, or what the event said before. Events after the last head are not covered.",
            "Matching heads do not prove that nothing changed: someone who can write to the database file can rewrite the events "
            "and the recorded heads together. Only a head kept elsewhere (an earlier export, a backup manifest, a printed report) "
            "shows that; external notarization/signing is still required for full immutability.",
        ],
    }


def _is_json_object(text: object) -> bool:
    try:
        return isinstance(json.loads(str(text or "{}")), dict)
    except ValueError:
        return False
