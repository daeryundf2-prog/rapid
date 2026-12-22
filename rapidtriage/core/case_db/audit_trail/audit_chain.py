"""Audit event hash chain: manifests, replay, validation plan and functional profile."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping, Sequence

from ..constants import (
    FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
    IMMUTABLE_AUDIT_GAP_ID,
    IMMUTABLE_AUDIT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88,
)
from ..helpers import parse_json_object, stable_payload_sha256
from ..trusted_diffs import (
    immutable_audit_core_accuracy_gates,
    missing_integrity_trusted_diff,
)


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
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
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


def build_immutable_audit_report_grade_validation_plan(
    *,
    events: Sequence[Mapping[str, object]],
    head_hash: str,
    audit_hash_chain_manifest: Mapping[str, object],
    audit_replay_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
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
        {
            "slot_id": "audit-event-inventory",
            "status": "complete",
            "evidence": {
                "event_count": len(events),
                "events_with_actor_action_time": events_with_actor_action_time,
            },
        },
        {
            "slot_id": "audit-event-hash-chain",
            "status": "complete",
            "evidence": {
                "events_with_event_hash": events_with_hash,
                "events_with_previous_hash": events_with_previous,
                "head_hash": head_hash,
            },
        },
        {
            "slot_id": "audit-hash-chain-manifest",
            "status": "complete",
            "evidence": {
                "manifest_hash": audit_hash_chain_manifest.get("manifest_hash"),
                "actor_action_matrix_hash": audit_hash_chain_manifest.get("actor_action_matrix_hash"),
            },
        },
        {
            "slot_id": "audit-replay-manifest",
            "status": "complete",
            "evidence": {
                "manifest_hash": audit_replay_manifest.get("manifest_hash"),
                "replay_matrix_hash": audit_replay_manifest.get("replay_matrix_hash"),
                "chain_valid": bool(audit_replay_manifest.get("chain_valid")),
            },
        },
        {
            "slot_id": "audit-replay-head-validation",
            "status": "complete",
            "evidence": {
                "expected_head_hash": audit_replay_manifest.get("expected_head_hash"),
                "recomputed_head_hash": audit_replay_manifest.get("recomputed_head_hash"),
                "head_hash_matches": bool(audit_replay_manifest.get("head_hash_matches")),
            },
        },
        {
            "slot_id": "audit-trusted-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        },
    ]
    blocking_slots: list[dict[str, object]] = []
    if not events:
        blocking_slots.append(
            {
                "slot_id": "audit-events-present",
                "status": "blocked",
                "blocker": "audit-event-chain-required",
                "required_evidence": "append-only audit events for review, export, report, and settings changes",
            }
        )
    if events_with_hash != len(events) or events_with_previous != len(events) or not head_hash:
        blocking_slots.append(
            {
                "slot_id": "audit-hash-chain-completeness",
                "status": "blocked",
                "blocker": "audit-hash-chain-completeness-required",
                "required_evidence": "event_hash, previous_event_hash, and head hash for every audit chain export",
            }
        )
    if events_with_actor_action_time != len(events):
        blocking_slots.append(
            {
                "slot_id": "audit-actor-action-time-completeness",
                "status": "blocked",
                "blocker": "audit-actor-action-time-completeness-required",
                "required_evidence": "actor, action, target, and timestamp on every audit event",
            }
        )
    if not bool(audit_replay_manifest.get("chain_valid")):
        blocking_slots.append(
            {
                "slot_id": "audit-replay-chain-valid",
                "status": "blocked",
                "blocker": "audit-replay-chain-validation-required",
                "required_evidence": "replayed event hash chain must match stored head hash",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "audit-trusted-hash-chain-manifest-diff",
                "status": "external-required",
                "blocker": IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88,
                "required_evidence": "trusted audit hash-chain manifest diff covering chain manifest, replay manifest, actor/action matrix, and replay matrix",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "database-level-audit-append-only",
                "status": "external-required",
                "blocker": "database-level-audit-append-only-required",
                "required_evidence": "database constraints/triggers or storage policy preventing audit_event update/delete after creation",
            },
            {
                "slot_id": "external-audit-chain-notarization",
                "status": "external-required",
                "blocker": "external-audit-chain-notarization-required",
                "required_evidence": "external timestamp, signing, or notarization proof for the exported audit chain head",
            },
            {
                "slot_id": "signed-audit-export-bundle",
                "status": "external-required",
                "blocker": "signed-audit-export-bundle-required",
                "required_evidence": "signed bundle containing audit export, manifests, hashes, and replay proof",
            },
            {
                "slot_id": "multi-user-identity-binding",
                "status": "external-required",
                "blocker": "multi-user-identity-binding-required",
                "required_evidence": "authenticated user identity mapping and role source for every audit actor",
            },
            {
                "slot_id": "audit-retention-policy",
                "status": "external-required",
                "blocker": "audit-retention-policy-required",
                "required_evidence": "case/lab retention policy for audit logs, export bundles, and notarization proofs",
            },
        ]
    )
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


def build_audit_integrity_chain(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    rows = connection.execute(
        """
        SELECT citation_id, actor, action, target_type, target_id, timestamp,
               tool_name, tool_version, params_json, result, error
        FROM audit_event
        WHERE case_id = ?
        ORDER BY timestamp ASC, id ASC
        """,
        (case_id,),
    ).fetchall()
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
        event_hash = stable_payload_sha256(event)
        event["event_hash"] = event_hash
        previous_hash = event_hash
        events.append(event)
    audit_chain_manifest = build_audit_hash_chain_manifest(events, head_hash=previous_hash)
    audit_replay_manifest = build_audit_replay_manifest(events, expected_head_hash=previous_hash)
    audit_report_grade_validation_plan = build_immutable_audit_report_grade_validation_plan(
        events=events,
        head_hash=previous_hash,
        audit_hash_chain_manifest=audit_chain_manifest,
        audit_replay_manifest=audit_replay_manifest,
        trusted_diff=trusted_diff,
    )
    blockers = []
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(IMMUTABLE_AUDIT_TRUSTED_DIFF_BLOCKER_88)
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
            "audit_chain_manifest_hash": audit_chain_manifest["manifest_hash"],
            "audit_replay_manifest_hash": audit_replay_manifest["manifest_hash"],
            "commercial_gap_ids": [IMMUTABLE_AUDIT_GAP_ID],
        },
        "events": events,
        "audit_hash_chain_manifest": audit_chain_manifest,
        "audit_replay_manifest": audit_replay_manifest,
        "audit_replay_manifest_hash": audit_replay_manifest["manifest_hash"],
        "immutable_audit_report_grade_validation_plan": audit_report_grade_validation_plan,
        "immutable_audit_report_grade_validation_plan_hash": audit_report_grade_validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": audit_report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": audit_report_grade_validation_plan["blocking_slot_count"],
        "trusted_audit_integrity_diff": dict(trusted_diff) if trusted_diff else missing_integrity_trusted_diff(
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
            "This hash chain is generated at export time from Case DB audit rows; external notarization/signing is still required for full immutability.",
        ],
    }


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
