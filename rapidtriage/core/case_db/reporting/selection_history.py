"""Evidence-selection history: version rows, hash chain, validation plan and trusted diff."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence

from ...forensic_accuracy import build_accuracy_gate
from ..constants import (
    EVIDENCE_SELECTION_REPORT_GRADE_BLOCKERS,
    EVIDENCE_SELECTION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from ..helpers import parse_json_list, parse_json_object, stable_payload_sha256
from .uplift import case_report_commercial_uplift_evidence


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
            "commercial_gap_ids": ["#65"],
            "history_status": "immutable-version-row",
        }
        history_row["history_viewer_locator"] = evidence_history_viewer_locator(history_row)
        history_row["row_hash"] = evidence_history_row_hash(history_row)
        history_row["core_accuracy_gates"] = evidence_selection_core_accuracy_gates(history_rows=[history_row])
        history.append(history_row)
    return history


def build_evidence_selection_version_history(items: Sequence[Mapping[str, object]]) -> dict[str, object]:
    history_count = sum(len(item.get("review_history") or []) for item in items if isinstance(item.get("review_history"), list))
    history_rows = [
        history
        for item in items
        if isinstance(item.get("review_history"), list)
        for history in item.get("review_history", [])
        if isinstance(history, Mapping)
    ]
    integrity_profile = build_evidence_history_integrity_profile(history_rows)
    history_manifest = build_evidence_selection_history_manifest(history_rows, integrity_profile)
    validation_plan = build_evidence_selection_history_report_grade_validation_plan(
        history_rows=history_rows,
        integrity_profile=integrity_profile,
        history_manifest=history_manifest,
        plan_context="case-db-report-export",
    )
    blockers = [
        "selection-history-is-database-append-only-but-not-multi-user-signed-collaboration",
        "review-inclusion-changes-still-require-source-verification-before-reporting",
        "trusted-evidence-history-diff-is-required-before-commercial-claim",
    ]
    blockers = sorted({*blockers, *EVIDENCE_SELECTION_REPORT_GRADE_BLOCKERS})
    gates = evidence_selection_core_accuracy_gates(
        history_rows=history_rows,
        history_manifest=history_manifest,
        report_grade_validation_plan=validation_plan,
    )
    return {
        "component": "evidence-selection-version-history",
        "status": "implemented-baseline-validation-required",
        "commercial_gap_ids": ["#65"],
        "selected_item_count": len(items),
        "review_history_count": history_count,
        "integrity_profile": integrity_profile,
        "history_manifest": history_manifest,
        "history_manifest_hash": history_manifest["manifest_hash"],
        "evidence_selection_report_grade_validation_plan": validation_plan,
        "evidence_selection_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "blockers": blockers,
        "recommended_validation": [
            "Review version rows for status, verification, tags, assignee, priority, and include-in-report changes.",
            "Export the Case DB report JSON with the final report so selection history remains reproducible.",
            "Attach signed multi-user history, trusted history diff, conflict-handling evidence, and reviewer identity/RBAC proof before final signed-history claims.",
        ],
        "core_accuracy_gates": gates,
        "commercial_uplift_evidence": case_report_commercial_uplift_evidence(
            item_number=65,
            component="evidence-selection-version-history",
            core_accuracy_gates=gates,
            blockers=blockers,
            source_refs=[
                f"selected_item_count:{len(items)}",
                f"review_history_count:{history_count}",
                f"history_manifest_hash:{history_manifest['manifest_hash']}",
            ],
            controls={
                "selected_item_count": len(items),
                "review_history_count": history_count,
                "history_head_hash": integrity_profile["head_hash"],
                "history_manifest_hash": history_manifest["manifest_hash"],
                "history_viewer_locator_count": history_manifest["history_viewer_locator_count"],
                "include_in_report_change_count": integrity_profile["include_in_report_change_count"],
                "row_hash_count": integrity_profile["row_hash_count"],
                "local_sqlite_history": True,
                "database_enforced_append_only": True,
                "append_only_trigger_count": 2,
                "multi_user_signed_history": False,
                "conflict_resolution": False,
                "evidence_selection_report_grade_validation_plan_present": True,
                "evidence_selection_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
                "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
                "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
            },
        ),
    }


def build_evidence_history_integrity_profile(history_rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    previous_hash = ""
    chained_rows = []
    changed_field_counts: dict[str, int] = {}
    include_change_count = 0
    for row in history_rows:
        changed_fields = [str(field) for field in row.get("changed_fields") or []]
        for field in changed_fields:
            changed_field_counts[field] = changed_field_counts.get(field, 0) + 1
        if "include_in_report" in changed_fields:
            include_change_count += 1
        row_hash = str(row.get("row_hash") or evidence_history_row_hash(row))
        chain_payload = {
            "review_citation_id": str(row.get("review_citation_id") or ""),
            "version": row.get("version"),
            "changed_at": str(row.get("changed_at") or ""),
            "row_hash": row_hash,
            "previous_history_hash": previous_hash,
        }
        history_hash = stable_payload_sha256(chain_payload)
        chained_rows.append({**chain_payload, "history_hash": history_hash})
        previous_hash = history_hash
    return {
        "profile_version": "evidence-selection-history-integrity-profile-v1",
        "commercial_gap_ids": ["#65"],
        "history_row_count": len(history_rows),
        "row_hash_count": sum(1 for row in history_rows if row.get("row_hash")),
        "head_hash": previous_hash,
        "include_in_report_change_count": include_change_count,
        "changed_field_counts": dict(sorted(changed_field_counts.items())),
        "chain_rows": chained_rows[:200],
        "chain_truncated": len(chained_rows) > 200,
        "tamper_evident_export_only": True,
        "database_enforced_append_only": True,
        "append_only_triggers": ["review_mark_history_no_update", "review_mark_history_no_delete"],
        "report_use_warning": "This hash chain is generated at export time; preserve the Case DB and export JSON, and attach a trusted history manifest before report-defensible use.",
    }


def build_evidence_selection_history_manifest(
    history_rows: Sequence[Mapping[str, object]],
    integrity_profile: Mapping[str, object],
) -> dict[str, object]:
    manifest_rows = []
    for row in history_rows:
        locator = row.get("history_viewer_locator") if isinstance(row.get("history_viewer_locator"), Mapping) else {}
        manifest_rows.append(
            {
                "review_citation_id": str(row.get("review_citation_id") or ""),
                "target_type": str(row.get("target_type") or ""),
                "target_id": str(row.get("target_id") or ""),
                "version": row.get("version"),
                "changed_at": str(row.get("changed_at") or ""),
                "actor_present": bool(str(row.get("actor") or "")),
                "changed_fields": [str(field) for field in row.get("changed_fields") or []],
                "row_hash": str(row.get("row_hash") or evidence_history_row_hash(row)),
                "history_viewer_locator": dict(locator),
            }
        )
    manifest_core: dict[str, object] = {
        "manifest_version": "evidence-selection-history-manifest-v1",
        "item_number": 65,
        "commercial_gap_ids": ["#65"],
        "history_row_count": len(history_rows),
        "row_hash_count": sum(1 for row in manifest_rows if row.get("row_hash")),
        "history_viewer_locator_count": sum(1 for row in manifest_rows if row.get("history_viewer_locator")),
        "include_in_report_change_count": int(integrity_profile.get("include_in_report_change_count") or 0),
        "history_head_hash": str(integrity_profile.get("head_hash") or ""),
        "changed_field_counts": dict(integrity_profile.get("changed_field_counts") or {}),
        "history_rows": manifest_rows[:500],
        "history_rows_truncated": len(manifest_rows) > 500,
        "history_rows_head_hash": stable_payload_sha256(manifest_rows),
        "append_only_enforcement": {
            "database_triggers": [
                "review_mark_history_no_update",
                "review_mark_history_no_delete",
            ],
            "database_enforced_append_only": True,
            "multi_user_signed_history": False,
            "conflict_resolution": False,
        },
        "report_use_boundary": "history manifest proves exported review-version rows only; attach signed multi-user history and trusted diff before report-defensible claims",
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def build_evidence_selection_history_report_grade_validation_plan(
    *,
    history_rows: Sequence[Mapping[str, object]],
    integrity_profile: Mapping[str, object],
    history_manifest: Mapping[str, object],
    plan_context: str,
) -> dict[str, object]:
    history_rows = list(history_rows)
    ready_slots = [
        {
            "slot_id": "evidence-history-version-rows",
            "status": "complete",
            "evidence": {"history_row_count": int(history_manifest.get("history_row_count") or 0)},
        },
        {
            "slot_id": "evidence-history-changed-fields",
            "status": "complete",
            "evidence": {"changed_field_counts": dict(integrity_profile.get("changed_field_counts") or {})},
        },
        {
            "slot_id": "evidence-history-previous-current-state",
            "status": "complete",
            "evidence": {
                "rows_with_previous_or_current": sum(
                    1
                    for row in history_rows
                    if row.get("previous") is not None or row.get("current") is not None
                )
            },
        },
        {
            "slot_id": "evidence-history-report-inclusion-changes",
            "status": "complete",
            "evidence": {
                "include_in_report_change_count": int(integrity_profile.get("include_in_report_change_count") or 0)
            },
        },
        {
            "slot_id": "evidence-history-row-hashes-and-chain",
            "status": "complete",
            "evidence": {
                "row_hash_count": int(integrity_profile.get("row_hash_count") or 0),
                "history_head_hash": integrity_profile.get("head_hash"),
                "manifest_hash": history_manifest.get("manifest_hash"),
            },
        },
        {
            "slot_id": "evidence-history-source-locators-and-local-append-only",
            "status": "complete",
            "evidence": {
                "history_viewer_locator_count": int(history_manifest.get("history_viewer_locator_count") or 0),
                "database_enforced_append_only": bool(
                    (history_manifest.get("append_only_enforcement") or {}).get("database_enforced_append_only")
                    if isinstance(history_manifest.get("append_only_enforcement"), Mapping)
                    else False
                ),
            },
        },
    ]
    blocking_slots = [
        {
            "slot_id": "evidence-history-signed-multi-user-history",
            "status": "external-required",
            "blocker": "signed-multi-user-history-required",
            "required_evidence": "signed multi-user history export with user identity, timestamps, and immutable history proofs",
        },
        {
            "slot_id": "evidence-history-trusted-diff",
            "status": "external-required",
            "blocker": "trusted-evidence-history-diff-required",
            "required_evidence": "trusted history manifest diff against independently generated review-history output",
        },
        {
            "slot_id": "evidence-history-conflict-handling",
            "status": "external-required",
            "blocker": "multi-user-conflict-handling-required",
            "required_evidence": "multi-user conflict creation, resolution, replay, and audit evidence",
        },
        {
            "slot_id": "evidence-history-database-trigger-review",
            "status": "external-required",
            "blocker": "database-trigger-enforcement-review-required",
            "required_evidence": "independent review proving update/delete trigger enforcement for history rows",
        },
        {
            "slot_id": "evidence-history-reviewer-identity-rbac",
            "status": "external-required",
            "blocker": "reviewer-identity-rbac-corpus-required",
            "required_evidence": "RBAC/reviewer identity corpus linking history rows to authenticated analysts",
        },
        {
            "slot_id": "evidence-history-replay-corpus",
            "status": "external-required",
            "blocker": "history-replay-corpus-required",
            "required_evidence": "known-answer replay corpus for report inclusion, status, tags, notes, assignee, and priority changes",
        },
    ]
    plan_core: dict[str, object] = {
        "profile_version": EVIDENCE_SELECTION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 65,
        "commercial_gap_ids": ["#65"],
        "plan_context": plan_context,
        "history_row_count": len(history_rows),
        "history_manifest_hash": history_manifest.get("manifest_hash"),
        "integrity_profile_hash": stable_payload_sha256(dict(integrity_profile)),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes exported selection history report-verifiable for local review, but it is not signed multi-user history until the external-required slots are attached.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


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
    }
    return stable_payload_sha256(payload)


def build_evidence_history_trusted_diff(
    rapid_history: Sequence[Mapping[str, object]],
    trusted_history: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "review-history-manifest",
) -> dict[str, object]:
    rapid_index = {evidence_history_diff_key(item): evidence_history_diff_value(item) for item in rapid_history}
    trusted_index = {evidence_history_diff_key(item): evidence_history_diff_value(item) for item in trusted_history}
    missing = sorted(key for key in trusted_index if key not in rapid_index)
    unexpected = sorted(key for key in rapid_index if key not in trusted_index)
    mismatched = [
        {"key": key, "rapid": rapid_index[key], "trusted": trusted_index[key]}
        for key in sorted(set(rapid_index).intersection(trusted_index))
        if rapid_index[key] != trusted_index[key]
    ]
    status = "pass" if not missing and not unexpected and not mismatched else "fail"
    return {
        "profile": "evidence-history-trusted-version-diff-v1",
        "item_number": 65,
        "trusted_tool": trusted_tool,
        "status": status,
        "rapid_count": len(rapid_index),
        "trusted_count": len(trusted_index),
        "missing": missing,
        "unexpected": unexpected,
        "mismatched": mismatched,
        "commercial_gap_ids": ["#65"],
        "commercial_claim_allowed": status == "pass",
    }


def evidence_history_diff_key(item: Mapping[str, object]) -> str:
    return "|".join(
        [
            str(item.get("review_citation_id") or ""),
            str(item.get("version") or ""),
            str(item.get("changed_at") or ""),
        ]
    )


def evidence_history_diff_value(item: Mapping[str, object]) -> dict[str, object]:
    return {
        "changed_fields": sorted(str(field) for field in item.get("changed_fields") or []),
        "previous": item.get("previous") or {},
        "current": item.get("current") or {},
    }


def evidence_selection_core_accuracy_gates(
    *,
    history_rows: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object] | None = None,
    history_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["multi-user/signing limitation warning"]
    if history_rows:
        satisfied.append("versioned review history rows")
    if any(item.get("changed_fields") or item.get("changed_fields_json") for item in history_rows):
        satisfied.append("changed fields captured")
    if any(item.get("previous") is not None or item.get("previous_json") for item in history_rows):
        satisfied.append("previous/current state captured")
    if any(
        "include_in_report" in json.dumps(item, ensure_ascii=False, sort_keys=True)
        for item in history_rows
    ):
        satisfied.append("report inclusion history")
    if history_manifest and history_manifest.get("manifest_hash"):
        satisfied.append("evidence history manifest")
    if history_manifest and int(history_manifest.get("row_hash_count") or 0) > 0:
        satisfied.append("history row hashes")
    if history_manifest and int(history_manifest.get("history_viewer_locator_count") or 0) > 0:
        satisfied.append("history source viewer locators")
    append_only = history_manifest.get("append_only_enforcement") if isinstance(history_manifest, Mapping) else None
    if isinstance(append_only, Mapping) and append_only.get("database_enforced_append_only"):
        satisfied.append("database append-only guardrails")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("evidence history report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("evidence history report-grade ready slots")
    evidence_refs = [f"review_history_count:{len(history_rows)}"]
    if history_manifest and history_manifest.get("manifest_hash"):
        evidence_refs.append(f"history_manifest_hash:{history_manifest.get('manifest_hash', '')}")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        evidence_refs.append(
            f"evidence_selection_report_grade_validation_plan_hash:{report_grade_validation_plan.get('validation_plan_sha256', '')}"
        )
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted evidence history diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            65,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]
