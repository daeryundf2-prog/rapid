"""Compare validation plan, trusted diff and reportability evidence."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
from .policy import (
    COMPARE_GAP_ID,
    COMPARE_NATIVE_CAPABILITIES,
    COMPARE_REPORT_GRADE_BLOCKERS,
    COMPARE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    COMPARE_TRUSTED_DIFF_BLOCKER,
    COMPARE_TRUSTED_TOOLS,
    stable_payload_sha256,
)


def compare_core_accuracy_gates(
    *,
    results: Sequence[Mapping[str, object]],
    mode: str,
    trusted_diff: Mapping[str, object] | None = None,
    review_profile: Mapping[str, object] | None = None,
    citation_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = []
    if mode == "multi" or len(results) >= 1:
        satisfied.append("A/B/C baseline compare")
    if all(result.get("left", {}).get("hashes") and result.get("right", {}).get("hashes") for result in results):
        satisfied.append("hash comparison")
    if any(isinstance(result.get("diff"), Mapping) and result["diff"].get("included") for result in results):
        satisfied.append("bounded text diff")
    if results:
        satisfied.append("status counts")
    review_profile = review_profile if isinstance(review_profile, Mapping) else {}
    if review_profile:
        satisfied.append("compare review profile")
    if int(review_profile.get("review_queue_count") or 0) > 0:
        satisfied.append("comparison review queue")
    if review_profile.get("selection_rationale"):
        satisfied.append("selection rationale captured")
    if int(review_profile.get("review_note_count") or 0) > 0:
        satisfied.append("bounded compare notes captured")
    citation_manifest = citation_manifest if isinstance(citation_manifest, Mapping) else {}
    if citation_manifest.get("manifest_hash"):
        satisfied.append("compare citation manifest hash")
    if int(citation_manifest.get("source_viewer_locator_count") or 0) > 0:
        satisfied.append("compare source viewer locators")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        satisfied.append("compare report-grade validation plan")
    if int(validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("compare report-grade ready slots")
    if not COMPARE_NATIVE_CAPABILITIES["binary_structure_aware_diff"]:
        satisfied.append("specialized diff limitation warning")
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted A/B/C comparison expected diff pass")
    evidence_refs = [
        f"mode:{mode}",
        f"result_count:{len(results)}",
        f"review_queue_count:{review_profile.get('review_queue_count', 0)}",
        f"review_note_count:{review_profile.get('review_note_count', 0)}",
        f"compare_citation_manifest_hash:{citation_manifest.get('manifest_hash', '')}",
        f"compare_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '')}",
        f"compare_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}",
        f"compare_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}",
        f"trusted_diff_status:{trusted_diff.get('status', 'missing')}",
    ]
    for result in results[:3]:
        evidence_refs.append(f"comparison_id:{result.get('comparison_id', '')}")
        evidence_refs.append(f"left:{result.get('left_path', '')}")
        evidence_refs.append(f"right:{result.get('right_path', '')}")
    return [build_accuracy_gate(52, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def build_compare_report_grade_validation_plan(
    *,
    results: Sequence[Mapping[str, object]],
    mode: str,
    review_profile: Mapping[str, object],
    citation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    status_counts = review_profile.get("status_counts") if isinstance(review_profile.get("status_counts"), Mapping) else {}

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    hash_complete = all(result.get("left", {}).get("hashes") and result.get("right", {}).get("hashes") for result in results)
    validation_slots = [
        slot(
            "compare-baseline-pair-or-abc-results",
            ready=bool(results),
            evidence=f"mode={mode} result_count={len(results)}",
            blocker_id="compare-results-required",
            operator_action="Emit at least one baseline comparison row before review.",
        ),
        slot(
            "compare-file-hash-inventory",
            ready=hash_complete,
            evidence=f"hash_complete={hash_complete}",
            blocker_id="compare-file-hash-inventory-required",
            operator_action="Compute MD5/SHA1/SHA256 for every compared side.",
        ),
        slot(
            "compare-bounded-diff-or-status-counts",
            ready=bool(status_counts),
            evidence=f"status_counts={dict(status_counts)}",
            blocker_id="compare-status-counts-required",
            operator_action="Emit status counts and bounded text diff metadata.",
        ),
        slot(
            "compare-review-profile-and-queue",
            ready=int(review_profile.get("review_queue_count") or 0) == len(results) and bool(results),
            evidence=f"review_queue_count={review_profile.get('review_queue_count', 0)}",
            blocker_id="compare-review-profile-required",
            operator_action="Create a review queue row for each comparison.",
        ),
        slot(
            "compare-citation-source-and-diff-locators",
            ready=bool(citation_manifest.get("manifest_hash"))
            and int(citation_manifest.get("source_viewer_locator_count") or 0) >= len(results) * 2,
            evidence=(
                f"manifest_hash={citation_manifest.get('manifest_hash', '')} "
                f"source_viewer_locator_count={citation_manifest.get('source_viewer_locator_count', 0)} "
                f"diff_locator_count={citation_manifest.get('diff_locator_count', 0)}"
            ),
            blocker_id="compare-citation-locators-required",
            operator_action="Attach source-viewer and diff-viewer locators for every comparison.",
        ),
        slot(
            "compare-selection-rationale-and-notes",
            ready=bool(review_profile.get("selection_rationale")) and int(review_profile.get("review_note_count") or 0) > 0,
            evidence=(
                f"selection_rationale_present={bool(review_profile.get('selection_rationale'))} "
                f"review_note_count={review_profile.get('review_note_count', 0)}"
            ),
            blocker_id="compare-selection-rationale-and-notes-required",
            operator_action="Record analyst selection rationale and bounded notes before report inclusion.",
        ),
        slot(
            "compare-web-three-pane-ui",
            ready=False,
            evidence="web_three_pane_compare_ui=false",
            blocker_id="web-three-pane-compare-ui-required",
            operator_action="Add web-side A/B/C panes with synchronized source, diff, and notes panels.",
        ),
        slot(
            "compare-semantic-binary-image-sqlite-mailbox-diff",
            ready=False,
            evidence="semantic_specialized_diff=false",
            blocker_id="semantic-binary-image-sqlite-mailbox-diff-required",
            operator_action="Add artifact-specific binary/hex, image, SQLite, mailbox, and timeline-aware diff viewers.",
        ),
        slot(
            "compare-persistent-case-db-notes",
            ready=False,
            evidence="persistent_case_db_compare_notes=false",
            blocker_id="persistent-case-db-compare-notes-required",
            operator_action="Persist comparison notes, review status, and report decisions in Case DB.",
        ),
        slot(
            "compare-timeline-aware-comparison",
            ready=False,
            evidence="timeline_aware_compare=false",
            blocker_id="timeline-aware-compare-not-implemented",
            operator_action="Add timeline-aware compare for ordered artifact sequences.",
        ),
        slot(
            "compare-reviewed-citation-signoff",
            ready=False,
            evidence="reviewed_citation_signoff=false",
            blocker_id="reviewed-comparison-citation-signoff-required",
            operator_action="Attach reviewer signoff to selected citations before court exhibit export.",
        ),
        slot(
            "compare-trusted-expected-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=COMPARE_TRUSTED_DIFF_BLOCKER,
            operator_action="Attach a passing trusted expected-diff manifest.",
        ),
    ]
    blockers = sorted(
        str(slot_row.get("blocker_id"))
        for slot_row in validation_slots
        if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
    )
    ready_slot_count = sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete")
    plan_core: dict[str, object] = {
        "profile_version": COMPARE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 52,
        "gap_id": COMPARE_GAP_ID,
        "batch_id": "commercial-uplift-051-055",
        "selected_track": "multi-evidence-compare-report-validation",
        "mode": mode,
        "result_count": len(results),
        "input_count": int(review_profile.get("input_count") or 0),
        "status_counts": dict(status_counts),
        "review_queue_count": int(review_profile.get("review_queue_count") or 0),
        "selection_rationale_present": bool(review_profile.get("selection_rationale")),
        "review_note_count": int(review_profile.get("review_note_count") or 0),
        "compare_citation_manifest_hash": str(citation_manifest.get("manifest_hash") or ""),
        "source_viewer_locator_count": int(citation_manifest.get("source_viewer_locator_count") or 0),
        "diff_locator_count": int(citation_manifest.get("diff_locator_count") or 0),
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": len(blockers),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(COMPARE_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage compare <baseline> <item-a> <item-b> --selection-rationale <why> --review-note <note> --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-051-060-known-answer.json --limit 52 --json",
        ],
        "report_guidance": {
            "allowed_use": "bounded-file-compare-triage-pivot",
            "forbidden_claim": "semantic artifact-specific comparison complete",
            "required_disclaimer": (
                "A/B/C compare output is a bounded file-level triage pivot until web-side multi-pane review, "
                "semantic specialized diff viewers, persistent Case DB notes, citation signoff, and trusted "
                "expected-diff manifests are attached."
            ),
        },
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def build_compare_trusted_diff(
    rapid_results: Sequence[Mapping[str, object]],
    trusted_results: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
    comparison_id: str = "compare-trusted-expected-diff",
) -> dict[str, object]:
    rapid_index = {_compare_diff_key(row): _compare_diff_values(row) for row in rapid_results}
    trusted_index = {_compare_diff_key(row): _compare_diff_values(row) for row in trusted_results}
    rapid_index.pop("", None)
    trusted_index.pop("", None)
    missing_in_trusted = sorted(key for key in rapid_index if key not in trusted_index)
    unexpected_in_trusted = sorted(key for key in trusted_index if key not in rapid_index)
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index) & set(trusted_index)):
        rapid = rapid_index[key]
        trusted = trusted_index[key]
        for field in ("status", "left_sha256", "right_sha256", "diff_sha256", "different_field_count"):
            if rapid.get(field) != trusted.get(field):
                mismatches.append({"row_key": key, "field": field, "rapid": rapid.get(field, ""), "trusted": trusted.get(field, "")})
    tool_accepted = trusted_tool.strip().lower() in COMPARE_TRUSTED_TOOLS
    status = "pass" if tool_accepted and rapid_index and trusted_index and not missing_in_trusted and not unexpected_in_trusted and not mismatches else "fail"
    return {
        "profile_version": "compare-trusted-expected-diff-v1",
        "comparison_id": comparison_id,
        "status": status,
        "blocker_id": "" if status == "pass" else COMPARE_TRUSTED_DIFF_BLOCKER,
        "trusted_tool": trusted_tool,
        "trusted_tool_accepted": tool_accepted,
        "accepted_trusted_tools": sorted(COMPARE_TRUSTED_TOOLS),
        "rapid_row_count": len(rapid_index),
        "trusted_row_count": len(trusted_index),
        "matched_count": len(set(rapid_index) & set(trusted_index)),
        "missing_in_trusted_count": len(missing_in_trusted),
        "unexpected_in_trusted_count": len(unexpected_in_trusted),
        "mismatch_count": len(mismatches),
        "mismatched_fields": mismatches[:50],
        "missing_in_trusted": missing_in_trusted[:50],
        "unexpected_in_trusted": unexpected_in_trusted[:50],
        "commercial_grade_evidence": status == "pass",
    }


def _compare_diff_key(row: Mapping[str, object]) -> str:
    comparison_id = str(row.get("comparison_id") or "").strip()
    if comparison_id:
        return comparison_id
    left = row.get("left") if isinstance(row.get("left"), Mapping) else {}
    right = row.get("right") if isinstance(row.get("right"), Mapping) else {}
    return f"{left.get('label', '')}:{left.get('path', '')}->{right.get('label', '')}:{right.get('path', '')}"


def _compare_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    left = row.get("left") if isinstance(row.get("left"), Mapping) else {}
    right = row.get("right") if isinstance(row.get("right"), Mapping) else {}
    left_hashes = left.get("hashes") if isinstance(left.get("hashes"), Mapping) else {}
    right_hashes = right.get("hashes") if isinstance(right.get("hashes"), Mapping) else {}
    diff = row.get("diff") if isinstance(row.get("diff"), Mapping) else {}
    preview = "\n".join(str(item) for item in diff.get("preview", []) if isinstance(item, str))
    fields = row.get("fields") if isinstance(row.get("fields"), Sequence) else []
    return {
        "status": str(row.get("status") or ""),
        "left_sha256": str(left_hashes.get("sha256") or ""),
        "right_sha256": str(right_hashes.get("sha256") or ""),
        "diff_sha256": hashlib.sha256(preview.encode("utf-8", errors="replace")).hexdigest() if preview else "",
        "different_field_count": sum(1 for field in fields if isinstance(field, Mapping) and field.get("status") == "different"),
    }


def compare_report_grade_assessment(*, mode: str, validation_plan: Mapping[str, object] | None = None) -> dict[str, object]:
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    return {
        "status": "implemented-baseline-validation-required",
        "mode": mode,
        "commercial_gap_ids": [COMPARE_GAP_ID],
        "ready_for_court_report": False,
        "blockers": list(COMPARE_REPORT_GRADE_BLOCKERS),
        "compare_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or ""),
        "compare_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
        "compare_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
        "recommended_validation": [
            "Confirm why the compared files were selected and record reviewer status before report inclusion.",
            "Use artifact-specific viewers/parsers for binary, image, SQLite, and mailbox semantic differences.",
        ],
    }


def compare_commercial_uplift_evidence(
    *,
    results: Sequence[Mapping[str, object]],
    mode: str,
    report_grade: Mapping[str, object],
    core_accuracy_gates: Sequence[Mapping[str, object]],
    max_text_bytes: int,
    diff_context: int,
    review_profile: Mapping[str, object] | None = None,
    citation_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    passed = []
    for gate in core_accuracy_gates:
        if gate.get("gap_id") == COMPARE_GAP_ID:
            passed.extend(str(item) for item in gate.get("satisfied_checks") or [])
    failed = [
        "binary-structure-aware-diff",
        "image-visual-diff",
        "sqlite-table-aware-diff",
        "persistent-compare-notes",
        COMPARE_TRUSTED_DIFF_BLOCKER,
    ]
    review_profile = review_profile if isinstance(review_profile, Mapping) else {}
    citation_manifest = citation_manifest if isinstance(citation_manifest, Mapping) else {}
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    return {
        "batch_id": "commercial-uplift-051-055",
        "item_numbers": [52],
        "implementation_track": "multi-evidence-compare-gate",
        "source_refs": [
            f"mode:{mode}",
            f"result_count:{len(results)}",
            f"compare_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '')}",
            *[f"comparison_id:{result.get('comparison_id', '')}" for result in results[:5]],
        ],
        "reportability_decision": compare_reportability_decision(
            mode=mode,
            results=results,
            failed_validation_check_ids=failed,
            commercial_blockers=list(report_grade.get("blockers") or []),
            validation_plan=validation_plan,
        ),
        "passed_validation_check_ids": sorted(set(passed)),
        "failed_validation_check_ids": failed,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "large_data_controls": {
            "max_text_bytes": max_text_bytes,
            "diff_context": diff_context,
            "result_count": len(results),
            "a_b_c_baseline_compare": mode == "multi",
            "bounded_text_diff": True,
            "compare_citation_manifest_present": bool(citation_manifest.get("manifest_hash")),
            "compare_citation_manifest_hash": str(citation_manifest.get("manifest_hash") or ""),
            "compare_report_grade_validation_plan_present": bool(validation_plan.get("validation_plan_sha256")),
            "compare_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or ""),
            "compare_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "compare_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "source_viewer_locator_count": int(citation_manifest.get("source_viewer_locator_count") or 0),
            "diff_locator_count": int(citation_manifest.get("diff_locator_count") or 0),
            "compare_review_profile_present": bool(review_profile),
            "review_queue_count": int(review_profile.get("review_queue_count") or 0),
            "selection_rationale_present": bool(review_profile.get("selection_rationale")),
            "review_note_count": int(review_profile.get("review_note_count") or 0),
            "persistent_compare_notes": bool(review_profile.get("persistent_compare_notes")),
            "binary_structure_aware_diff": False,
            "timeline_aware_compare": False,
        },
        "reporting_status": "implemented-baseline-validation-required",
    }


def compare_reportability_decision(
    *,
    mode: str,
    results: Sequence[Mapping[str, object]],
    failed_validation_check_ids: Sequence[str],
    commercial_blockers: Sequence[str],
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    blockers = {str(item) for item in commercial_blockers if str(item)}
    blockers.update(f"check:{item}" for item in failed_validation_check_ids)
    return {
        "profile_version": "compare-reportability-decision-v1",
        "commercial_gap_ids": [COMPARE_GAP_ID],
        "decision": "do-not-report-compare-output-as-semantic-diff-complete",
        "allowed_use": "bounded-file-compare-triage-pivot",
        "blockers": sorted(blockers),
        "mode": mode,
        "result_count": len(results),
        "ready_for_court_report": False,
        "compare_report_grade_validation_plan_present": bool(validation_plan.get("validation_plan_sha256")),
        "compare_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or ""),
        "compare_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
        "compare_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
        "required_before_report": [
            "record analyst-selected comparison rationale and persistent compare notes",
            "run semantic binary, image, SQLite, mailbox, or timeline-aware viewers for specialized evidence",
            "attach source hashes and reviewed citations for each compared item",
        ],
    }
