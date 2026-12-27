"""Audit event hash chain: manifests, replay, validation plan and functional profile."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping, Sequence

from ...evidence_text import json_text
from ...trusted_diff import missing_trusted_diff
from ...validation_state import move_unrecorded_slots
from ..audit_events import insert_audit_event
from ..base import now_iso
from ..citations import next_citation_id_for_connection
from ..constants import (
    AUDIT_HEAD_ACTION,
    FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
    IMMUTABLE_AUDIT_GAP_ID,
    IMMUTABLE_AUDIT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88,
)
from ..helpers import optional_int, parse_json_object, stable_payload_sha256
from ..trusted_diffs import immutable_audit_core_accuracy_gates
from ..validation_plans import blocked_slot, external_slot, ready_slot


def build_audit_hash_chain_manifest(events: Sequence[Mapping[str, object]], *, head_hash: str) -> dict[str, object]:
    actor_action_matrix = build_audit_actor_action_matrix(events)
    manifest_core = {
        "profile_version": "audit-hash-chain-manifest-v1",
        "item_number": 88,
        "event_count": len(events),
        "head_hash": head_hash,
        "event_hashes": [str(item.get("event_hash") or "") for item in events],
        "previous_event_hashes": [str(item.get("previous_event_hash") or "") for item in events],
        "citation_ids": sorted(str(item.get("citation_id") or "") for item in events if item.get("citation_id")),
        "actions": sorted({str(item.get("action") or "") for item in events if item.get("action")}),
        "actor_action_matrix": actor_action_matrix,
        "actor_action_matrix_hash": actor_action_matrix["matrix_hash"],
        "commercial_gap_ids": [IMMUTABLE_AUDIT_GAP_ID],
        "commercial_claim_allowed": False,
        "external_notarization_required": True,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def build_audit_actor_action_matrix(events: Sequence[Mapping[str, object]]) -> dict[str, object]:
    rows = []
    for index, item in enumerate(events):
        row = {
            "index": index,
            "citation_id": str(item.get("citation_id") or ""),
            "actor": str(item.get("actor") or ""),
            "action": str(item.get("action") or ""),
            "target_type": str(item.get("target_type") or ""),
            "target_id": str(item.get("target_id") or ""),
            "timestamp_present": bool(item.get("timestamp")),
            "event_hash_present": bool(item.get("event_hash")),
            "previous_event_hash_present": "previous_event_hash" in item,
        }
        rows.append({**row, "row_hash": stable_payload_sha256(row)})
    matrix_core = {
        "profile_version": "audit-actor-action-matrix-v1",
        "item_number": 88,
        "event_count": len(rows),
        "rows": rows,
        "all_rows_actor_action_timestamp": bool(rows) and all(
            bool(row["actor"]) and bool(row["action"]) and bool(row["timestamp_present"]) for row in rows
        ),
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}


def build_audit_replay_manifest(events: Sequence[Mapping[str, object]], *, expected_head_hash: str) -> dict[str, object]:
    previous_hash = ""
    replay_rows = []
    mismatch_indexes = []
    for index, event in enumerate(events):
        replay_core = {
            key: value
            for key, value in event.items()
            if key != "event_hash"
        }
        recomputed_hash = stable_payload_sha256(replay_core)
        stored_hash = str(event.get("event_hash") or "")
        expected_previous = previous_hash
        stored_previous = str(event.get("previous_event_hash") or "")
        matches = stored_hash == recomputed_hash and stored_previous == expected_previous
        if not matches:
            mismatch_indexes.append(index)
        replay_rows.append(
            {
                "index": index,
                "citation_id": str(event.get("citation_id") or ""),
                "stored_event_hash": stored_hash,
                "recomputed_event_hash": recomputed_hash,
                "stored_previous_event_hash": stored_previous,
                "expected_previous_event_hash": expected_previous,
                "chain_link_valid": matches,
            }
        )
        previous_hash = stored_hash
    replay_matrix_hash = stable_payload_sha256({"profile": "audit-replay-row-matrix-v1", "rows": replay_rows})
    manifest_core: dict[str, object] = {
        "profile_version": "audit-replay-manifest-v1",
        "item_number": 44,
        "batch_id": FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
        "gap_id": "#44",
        "commercial_gap_ids": [IMMUTABLE_AUDIT_GAP_ID],
        "event_count": len(events),
        "expected_head_hash": expected_head_hash,
        "recomputed_head_hash": previous_hash,
        "head_hash_matches": previous_hash == expected_head_hash,
        "chain_valid": not mismatch_indexes and previous_hash == expected_head_hash,
        "mismatch_indexes": mismatch_indexes,
        "replay_rows": replay_rows[:100],
        "replay_row_count": len(replay_rows),
        "replay_matrix_hash": replay_matrix_hash,
        "external_notarization_required": True,
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


# WHY: the case DB schema (constants.py) creates these triggers so audit_event rows cannot be updated or deleted;
# the plan reads sqlite_master evidence because a database file can be edited to drop them.
AUDIT_APPEND_ONLY_TRIGGERS = ("audit_event_no_delete", "audit_event_no_update")


def audit_append_only_triggers(connection: sqlite3.Connection) -> list[str]:
    """The append-only triggers of ``audit_event`` that this database still has."""
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_event' AND name IN (?, ?) ORDER BY name",
        AUDIT_APPEND_ONLY_TRIGGERS,
    ).fetchall()
    return [str(row[0]) for row in rows]


def build_immutable_audit_report_grade_validation_plan(
    *,
    events: Sequence[Mapping[str, object]],
    head_hash: str,
    audit_hash_chain_manifest: Mapping[str, object],
    audit_replay_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
    append_only_triggers: Sequence[str] = (),
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    events_with_hash = sum(1 for item in events if item.get("event_hash"))
    events_with_previous = sum(1 for item in events if "previous_event_hash" in item)
    events_with_actor_action_time = sum(
        1
        for item in events
        if item.get("actor") and item.get("action") and item.get("target_type") and item.get("timestamp")
    )
    ready_slots = [
        ready_slot(
            "audit-event-inventory",
            {
                "event_count": len(events),
                "events_with_actor_action_time": events_with_actor_action_time,
            },
        ),
        ready_slot(
            "audit-event-hash-chain",
            {
                "events_with_event_hash": events_with_hash,
                "events_with_previous_hash": events_with_previous,
                "head_hash": head_hash,
            },
        ),
        ready_slot(
            "audit-hash-chain-manifest",
            {
                "manifest_hash": audit_hash_chain_manifest.get("manifest_hash"),
                "actor_action_matrix_hash": audit_hash_chain_manifest.get("actor_action_matrix_hash"),
            },
        ),
        ready_slot(
            "audit-replay-manifest",
            {
                "manifest_hash": audit_replay_manifest.get("manifest_hash"),
                "replay_matrix_hash": audit_replay_manifest.get("replay_matrix_hash"),
                "chain_valid": bool(audit_replay_manifest.get("chain_valid")),
            },
        ),
        ready_slot(
            "audit-replay-head-validation",
            {
                "expected_head_hash": audit_replay_manifest.get("expected_head_hash"),
                "recomputed_head_hash": audit_replay_manifest.get("recomputed_head_hash"),
                "head_hash_matches": bool(audit_replay_manifest.get("head_hash_matches")),
            },
        ),
        ready_slot(
            "audit-trusted-diff-disclosure",
            {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        ),
    ]
    blocking_slots: list[dict[str, object]] = []
    if not events:
        blocking_slots.append(
            blocked_slot(
                "audit-events-present",
                "audit-event-chain-required",
                "append-only audit events for review, export, report, and settings changes",
            )
        )
    if events_with_hash != len(events) or events_with_previous != len(events) or not head_hash:
        blocking_slots.append(
            blocked_slot(
                "audit-hash-chain-completeness",
                "audit-hash-chain-completeness-required",
                "event_hash, previous_event_hash, and head hash for every audit chain export",
            )
        )
    if events_with_actor_action_time != len(events):
        blocking_slots.append(
            blocked_slot(
                "audit-actor-action-time-completeness",
                "audit-actor-action-time-completeness-required",
                "actor, action, target, and timestamp on every audit event",
            )
        )
    if not bool(audit_replay_manifest.get("chain_valid")):
        blocking_slots.append(
            blocked_slot(
                "audit-replay-chain-valid",
                "audit-replay-chain-validation-required",
                "replayed event hash chain must match stored head hash",
            )
        )
    if trusted_status != "pass":
        blocking_slots.append(
            external_slot(
                "audit-trusted-hash-chain-manifest-diff",
                IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88,
                "trusted audit hash-chain manifest diff covering chain manifest, replay manifest, actor/action matrix, and replay matrix",
            )
        )
    if sorted(append_only_triggers) == list(AUDIT_APPEND_ONLY_TRIGGERS):
        ready_slots.append(ready_slot("database-level-audit-append-only", {"sqlite_triggers": sorted(append_only_triggers)}))
    else:
        blocking_slots.append(
            external_slot(
                "database-level-audit-append-only",
                "database-level-audit-append-only-required",
                "database constraints/triggers or storage policy preventing audit_event update/delete after creation",
            )
        )
    blocking_slots.extend(
        [
            external_slot(
                "external-audit-chain-notarization",
                "external-audit-chain-notarization-required",
                "external timestamp, signing, or notarization proof for the exported audit chain head",
            ),
            external_slot(
                "signed-audit-export-bundle",
                "signed-audit-export-bundle-required",
                "signed bundle containing audit export, manifests, hashes, and replay proof",
            ),
            external_slot(
                "multi-user-identity-binding",
                "multi-user-identity-binding-required",
                "authenticated user identity mapping and role source for every audit actor",
            ),
            external_slot(
                "audit-retention-policy",
                "audit-retention-policy-required",
                "case/lab retention policy for audit logs, export bundles, and notarization proofs",
            ),
        ]
    )
    move_unrecorded_slots(ready_slots, blocking_slots)
    plan_core: dict[str, object] = {
        "profile_version": IMMUTABLE_AUDIT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 88,
        "commercial_gap_ids": [IMMUTABLE_AUDIT_GAP_ID],
        "plan_context": "case-db-report-export",
        "audit_hash_chain_manifest_hash": audit_hash_chain_manifest.get("manifest_hash"),
        "audit_replay_manifest_hash": audit_replay_manifest.get("manifest_hash"),
        "actor_action_matrix_hash": audit_hash_chain_manifest.get("actor_action_matrix_hash"),
        "replay_matrix_hash": audit_replay_manifest.get("replay_matrix_hash"),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes export-time audit chains reproducible and reviewable, but immutable/court claims require database append-only controls, external notarization/signing, identity binding, retention policy, and trusted-chain evidence.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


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


def build_audit_integrity_chain(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    rows, heads = _audit_rows(connection, case_id)
    events = _chained_events(rows)
    previous_hash = str(events[-1]["event_hash"]) if events else ""
    recorded_heads = _check_recorded_heads(rows, events, heads)
    mismatched = [head for head in recorded_heads if head["matches"] is False]
    audit_chain_manifest = build_audit_hash_chain_manifest(events, head_hash=previous_hash)
    audit_replay_manifest = build_audit_replay_manifest(events, expected_head_hash=previous_hash)
    audit_report_grade_validation_plan = build_immutable_audit_report_grade_validation_plan(
        events=events,
        head_hash=previous_hash,
        audit_hash_chain_manifest=audit_chain_manifest,
        audit_replay_manifest=audit_replay_manifest,
        trusted_diff=trusted_diff,
        append_only_triggers=audit_append_only_triggers(connection),
    )
    blockers = []
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88)
    if mismatched:
        blockers.append(AUDIT_HEAD_MISMATCH_BLOCKER)
    blockers = sorted({*blockers, *audit_report_grade_validation_plan["blockers"]})
    return {
        "status": "tamper-evident-export-chain",
        "commercial_gap_ids": [IMMUTABLE_AUDIT_GAP_ID],
        "functional_priority_profile": audit_integrity_functional_profile(
            events=events,
            head_hash=previous_hash,
            audit_hash_chain_manifest=audit_chain_manifest,
            audit_replay_manifest=audit_replay_manifest,
            trusted_diff=trusted_diff,
            report_grade_validation_plan=audit_report_grade_validation_plan,
        ),
        "summary": {
            "event_count": len(events),
            "head_hash": previous_hash,
            "recorded_head_count": len(recorded_heads),
            "recorded_head_mismatch_count": len(mismatched),
            "audit_chain_manifest_hash": audit_chain_manifest["manifest_hash"],
            "audit_replay_manifest_hash": audit_replay_manifest["manifest_hash"],
            "commercial_gap_ids": [IMMUTABLE_AUDIT_GAP_ID],
        },
        "events": events,
        "recorded_heads": recorded_heads,
        "audit_hash_chain_manifest": audit_chain_manifest,
        "audit_replay_manifest": audit_replay_manifest,
        "audit_replay_manifest_hash": audit_replay_manifest["manifest_hash"],
        "immutable_audit_report_grade_validation_plan": audit_report_grade_validation_plan,
        "immutable_audit_report_grade_validation_plan_hash": audit_report_grade_validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": audit_report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": audit_report_grade_validation_plan["blocking_slot_count"],
        "trusted_audit_integrity_diff": dict(trusted_diff) if trusted_diff else missing_trusted_diff(
            IMMUTABLE_AUDIT_GAP_ID,
            IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88,
            trusted_tool="audit-hash-chain-manifest",
        ),
        "core_accuracy_gates": immutable_audit_core_accuracy_gates(
            events=events,
            head_hash=previous_hash,
            audit_hash_chain_manifest=audit_chain_manifest,
            audit_replay_manifest=audit_replay_manifest,
            trusted_diff=trusted_diff,
            report_grade_validation_plan=audit_report_grade_validation_plan,
        ),
        "blockers": blockers,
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


def audit_integrity_functional_profile(
    *,
    events: Sequence[Mapping[str, object]],
    head_hash: str,
    audit_hash_chain_manifest: Mapping[str, object],
    audit_replay_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    events_with_hash = sum(1 for item in events if item.get("event_hash"))
    events_with_previous = sum(1 for item in events if "previous_event_hash" in item)
    failed_checks: list[str] = []
    if not events:
        failed_checks.append("audit-event-chain-empty")
    if events_with_hash != len(events):
        failed_checks.append("audit-event-hash-missing")
    if events_with_previous != len(events):
        failed_checks.append("audit-previous-hash-missing")
    if not head_hash:
        failed_checks.append("audit-head-hash-missing")
    if not audit_hash_chain_manifest.get("manifest_hash"):
        failed_checks.append("audit-chain-manifest-hash-missing")
    if not audit_replay_manifest.get("manifest_hash"):
        failed_checks.append("audit-replay-manifest-hash-missing")
    if audit_replay_manifest and not bool(audit_replay_manifest.get("chain_valid")):
        failed_checks.append("audit-replay-chain-invalid")
    if not trusted_diff or trusted_diff.get("status") != "pass":
        failed_checks.append(IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88)
    if not report_grade_validation_plan or not report_grade_validation_plan.get("validation_plan_sha256"):
        failed_checks.append("immutable-audit-report-grade-validation-plan-missing")
    else:
        failed_checks.extend(str(blocker) for blocker in report_grade_validation_plan.get("blockers") or [])
    failed_checks = sorted(dict.fromkeys(failed_checks))
    return {
        "item_number": 44,
        "batch_id": FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "audit_event_count": len(events),
            "events_with_event_hash": events_with_hash,
            "events_with_previous_hash": events_with_previous,
            "head_hash_present": bool(head_hash),
            "audit_chain_manifest_hash": str(audit_hash_chain_manifest.get("manifest_hash") or ""),
            "audit_replay_manifest_hash": str(audit_replay_manifest.get("manifest_hash") or ""),
            "audit_replay_chain_valid": bool(audit_replay_manifest.get("chain_valid")),
            "external_notarization_required": True,
            "trusted_diff_status": str(trusted_diff.get("status")) if trusted_diff else "missing",
            "immutable_audit_report_grade_validation_plan_hash": str(
                (report_grade_validation_plan or {}).get("validation_plan_sha256") or ""
            ),
            "report_grade_ready_slot_count": int((report_grade_validation_plan or {}).get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int((report_grade_validation_plan or {}).get("blocking_slot_count") or 0),
        },
        "passed_validation_check_ids": [
            "audit-events-exported",
            "previous-entry-hash-chain-generated",
            "head-hash-recorded",
            "audit-chain-manifest-hash-recorded",
            "audit-replay-manifest-hash-recorded",
            "external-notarization-limitation-disclosed",
            "immutable-audit-report-grade-validation-plan-exported",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "tamper-evident-case-audit-chain",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "External signing/notarization is still required for full tamper-evident release evidence.",
        },
    }
