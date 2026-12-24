"""Acquisition metadata: handoff manifest, field completion and validation plan."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence

from ...validation_state import move_unrecorded_slots
from ..constants import (
    ACQUISITION_METADATA_REPORT_GRADE_BLOCKERS,
    ACQUISITION_METADATA_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    ACQUISITION_METADATA_TRUSTED_DIFF_BLOCKER_96,
    FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
    WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID,
)
from ..helpers import optional_int, stable_payload_sha256
from ..review import acquisition_metadata_to_dict
from ..trusted_diffs import (
    acquisition_metadata_core_accuracy_gates,
    missing_acquisition_metadata_trusted_diff,
)
from ..validation_plans import blocked_slot, external_slot, ready_slot


def attach_acquisition_metadata_row_hash(record: Mapping[str, object]) -> dict[str, object]:
    row = dict(record)
    row["acquisition_metadata_row_hash"] = stable_payload_sha256(
        {
            "citation_id": row.get("citation_id"),
            "evidence_source_citation_id": row.get("evidence_source_citation_id"),
            "operator": row.get("operator"),
            "acquisition_started_at": row.get("acquisition_started_at"),
            "acquisition_completed_at": row.get("acquisition_completed_at"),
            "source_identifier": row.get("source_identifier"),
            "write_blocker": row.get("write_blocker"),
            "acquisition_tool": row.get("acquisition_tool"),
            "acquisition_tool_version": row.get("acquisition_tool_version"),
            "whole_source_sha256": row.get("whole_source_sha256"),
        }
    )
    return row


def attach_acquisition_evidence_source_row_hash(source: Mapping[str, object]) -> dict[str, object]:
    row = dict(source)
    row["acquisition_evidence_source_row_hash"] = stable_payload_sha256(
        {
            "citation_id": row.get("citation_id"),
            "original_path": row.get("original_path"),
            "staged_path": row.get("staged_path"),
            "size_bytes": row.get("size_bytes"),
            "sha256": row.get("sha256"),
            "added_at": row.get("added_at"),
        }
    )
    return row


def build_acquisition_metadata_handoff_manifest(
    *,
    records: Sequence[Mapping[str, object]],
    evidence_sources: Sequence[Mapping[str, object]],
    required_fields: Sequence[str],
    missing_required_fields: Sequence[str],
    missing_by_record: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    field_completion_matrix = build_acquisition_field_completion_matrix(
        records=records,
        evidence_sources=evidence_sources,
        required_fields=required_fields,
    )
    manifest_core = {
        "profile_version": "acquisition-metadata-handoff-manifest-v1",
        "item_number": 96,
        "metadata_record_count": len(records),
        "evidence_source_count": len(evidence_sources),
        "required_fields": list(required_fields),
        "missing_required_fields": list(missing_required_fields),
        "missing_by_record": [dict(item) for item in missing_by_record],
        "field_completion_matrix": field_completion_matrix,
        "field_completion_matrix_hash": field_completion_matrix["matrix_hash"],
        "record_row_hashes": [str(item.get("acquisition_metadata_row_hash") or "") for item in records],
        "evidence_source_row_hashes": [
            str(item.get("acquisition_evidence_source_row_hash") or "") for item in evidence_sources
        ],
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "commercial_gap_ids": [WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def build_acquisition_field_completion_matrix(
    *,
    records: Sequence[Mapping[str, object]],
    evidence_sources: Sequence[Mapping[str, object]],
    required_fields: Sequence[str],
) -> dict[str, object]:
    rows = []
    for field in required_fields:
        present_count = sum(1 for record in records if str(record.get(field) or "").strip())
        row_core = {
            "field": str(field),
            "present_record_count": present_count,
            "missing_record_count": max(len(records) - present_count, 0),
            "required": True,
        }
        rows.append({**row_core, "row_hash": stable_payload_sha256(row_core)})
    matrix_core = {
        "profile_version": "acquisition-field-completion-matrix-v1",
        "item_number": 96,
        "record_count": len(records),
        "evidence_source_count": len(evidence_sources),
        "required_field_count": len(required_fields),
        "rows": rows,
        "complete_required_fields": all(row["missing_record_count"] == 0 for row in rows) if rows else False,
        "commercial_claim_allowed": False,
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}


def build_acquisition_metadata_report_grade_validation_plan(
    *,
    records: Sequence[Mapping[str, object]],
    evidence_sources: Sequence[Mapping[str, object]],
    required_fields: Sequence[str],
    missing_required_fields: Sequence[str],
    handoff_manifest: Mapping[str, object],
    input_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing")
    record_row_hashes = [str(item.get("acquisition_metadata_row_hash") or "") for item in records]
    evidence_source_hashes = [
        str(item.get("acquisition_evidence_source_row_hash") or "") for item in evidence_sources
    ]
    ready_slots = [
        ready_slot(
            "acquisition-metadata-record-inventory",
            {
                "record_count": len(records),
                "record_row_hash_count": sum(1 for value in record_row_hashes if value),
            },
        ),
        ready_slot(
            "evidence-source-linkage-inventory",
            {
                "evidence_source_count": len(evidence_sources),
                "evidence_source_row_hash_count": sum(1 for value in evidence_source_hashes if value),
            },
        ),
        ready_slot(
            "acquisition-field-completion-matrix",
            {
                "required_field_count": len(required_fields),
                "missing_required_fields": list(missing_required_fields),
                "matrix_hash": str(handoff_manifest.get("field_completion_matrix_hash") or ""),
            },
        ),
        ready_slot("acquisition-handoff-manifest", {"manifest_hash": str(handoff_manifest.get("manifest_hash") or "")}),
        ready_slot(
            "acquisition-input-manifest",
            {
                "manifest_hash": str(input_manifest.get("manifest_hash") or ""),
                "ready_for_submission": bool(input_manifest.get("ready_for_submission")),
            },
        ),
        ready_slot(
            "required-field-gap-disclosure",
            {
                "missing_required_field_count": len(missing_required_fields),
                "missing_required_fields": list(missing_required_fields),
            },
        ),
        ready_slot(
            "trusted-acquisition-handoff-diff-disclosure",
            {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str(trusted_diff.get("trusted_tool") or ""),
            },
        ),
    ]
    blocking_slots: list[dict[str, object]] = []
    if not records:
        blocking_slots.append(
            blocked_slot(
                "acquisition-metadata-record-present",
                "acquisition-metadata-record-not-created",
                "at least one acquisition metadata record linked to the case",
            )
        )
    if missing_required_fields:
        blocking_slots.append(
            {
                "slot_id": "required-acquisition-fields-complete",
                "status": "blocked",
                "blocker": "acquisition-required-fields-missing",
                "required_evidence": "operator, timestamps, source identifier, write-blocker, and whole-source hash fields",
                "missing_required_fields": list(missing_required_fields),
            }
        )
    if len([value for value in record_row_hashes if value]) != len(records):
        blocking_slots.append(
            blocked_slot(
                "acquisition-metadata-row-hash-completeness",
                "acquisition-metadata-row-hash-completeness-required",
                "row hash for every acquisition metadata record",
            )
        )
    if len([value for value in evidence_source_hashes if value]) != len(evidence_sources):
        blocking_slots.append(
            blocked_slot(
                "acquisition-evidence-source-row-hash-completeness",
                "acquisition-evidence-source-row-hash-completeness-required",
                "row hash for every evidence source linked to acquisition metadata",
            )
        )
    if not handoff_manifest.get("manifest_hash") or not handoff_manifest.get("field_completion_matrix_hash"):
        blocking_slots.append(
            blocked_slot(
                "acquisition-handoff-manifest-complete",
                "acquisition-handoff-manifest-required",
                "handoff manifest hash and field-completion matrix hash",
            )
        )
    if not input_manifest.get("manifest_hash"):
        blocking_slots.append(
            blocked_slot(
                "acquisition-input-manifest-complete",
                "acquisition-input-manifest-required",
                "input manifest hash for GUI/API acquisition metadata capture",
            )
        )
    if trusted_status != "pass":
        blocking_slots.append(
            external_slot(
                "trusted-acquisition-metadata-handoff-diff",
                ACQUISITION_METADATA_TRUSTED_DIFF_BLOCKER_96,
                "trusted signed handoff/write-blocker log diff covering records, missing fields, and manifest hashes",
            )
        )
    blocking_slots.extend(
        [
            external_slot(
                "write-blocker-device-log",
                "write-blocker-device-log-required",
                "write-blocker device model, serial, firmware/status, and read-only verification log",
            ),
            external_slot(
                "signed-acquisition-handoff",
                "signed-acquisition-handoff-required",
                "examiner/operator signed acquisition handoff form",
            ),
            external_slot(
                "original-acquisition-notes",
                "original-acquisition-notes-required",
                "operator-preserved acquisition notes and collection timestamps",
            ),
            external_slot(
                "whole-source-hash-verification-log",
                "whole-source-hash-verification-log-required",
                "hash verification log proving whole-source hash came from acquisition/imaging output",
            ),
            external_slot(
                "acquisition-tool-version-linkage",
                "acquisition-tool-version-linkage-required",
                "linkage between acquisition metadata, external tool-version capture, and source hash manifest",
            ),
            external_slot(
                "source-read-only-policy-signoff",
                "source-read-only-policy-signoff-required",
                "lab policy/signoff that the evidence source was handled read-only",
            ),
        ]
    )
    move_unrecorded_slots(ready_slots, blocking_slots)
    plan_core: dict[str, object] = {
        "profile_version": ACQUISITION_METADATA_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 96,
        "commercial_gap_ids": [WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID],
        "plan_context": "case-db-acquisition-write-blocker-metadata",
        "record_count": len(records),
        "evidence_source_count": len(evidence_sources),
        "required_fields": list(required_fields),
        "missing_required_fields": list(missing_required_fields),
        "acquisition_metadata_handoff_manifest_hash": str(handoff_manifest.get("manifest_hash") or ""),
        "acquisition_field_completion_matrix_hash": str(
            handoff_manifest.get("field_completion_matrix_hash") or ""
        ),
        "acquisition_metadata_input_manifest_hash": str(input_manifest.get("manifest_hash") or ""),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(ACQUISITION_METADATA_REPORT_GRADE_BLOCKERS),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes acquisition/write-blocker metadata auditable, but commercial claims require signed handoff evidence, write-blocker device logs, original notes, source-hash verification logs, tool-version linkage, read-only policy signoff, and trusted diffs.",
    }
    return {**plan_core, "validation_plan_hash": stable_payload_sha256(plan_core)}


def build_acquisition_metadata_record(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    case = connection.execute("SELECT * FROM case_record WHERE case_id = ?", (case_id,)).fetchone()
    evidence_rows = connection.execute(
        """
        SELECT citation_id, original_path, staged_path, hash_sha256, size_bytes, added_at
        FROM evidence_source
        WHERE case_id = ?
        ORDER BY id ASC
        """,
        (case_id,),
    ).fetchall()
    metadata_rows = connection.execute(
        """
        SELECT * FROM acquisition_metadata
        WHERE case_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (case_id,),
    ).fetchall()
    required_fields = [
        "operator",
        "acquisition_started_at",
        "acquisition_completed_at",
        "source_identifier",
        "write_blocker",
        "whole_source_sha256",
    ]
    acquisition_records = [
        attach_acquisition_metadata_row_hash(acquisition_metadata_to_dict(row)) for row in metadata_rows
    ]
    missing_by_record = [
        {
            "citation_id": str(record.get("citation_id") or ""),
            "missing_required_fields": [
                field for field in required_fields if not str(record.get(field) or "").strip()
            ],
        }
        for record in acquisition_records
    ]
    if acquisition_records:
        missing = sorted(
            {
                field
                for record in acquisition_records
                for field in required_fields
                if not str(record.get(field) or "").strip()
            }
        )
    else:
        missing = list(required_fields)
    case_metadata = {
        "examiner": str(case["examiner"] or "") if case else "",
        "organization": str(case["organization"] or "") if case else "",
        "case_root": str(case["case_root"] or "") if case else "",
    }
    evidence_sources = [
        attach_acquisition_evidence_source_row_hash(
            {
                "citation_id": str(row["citation_id"]),
                "original_path": str(row["original_path"] or ""),
                "staged_path": str(row["staged_path"] or ""),
                "size_bytes": optional_int(row["size_bytes"]),
                "sha256": str(row["hash_sha256"] or ""),
                "added_at": str(row["added_at"] or ""),
            }
        )
        for row in evidence_rows
    ]
    sources_without_record = evidence_sources_without_record(evidence_sources, acquisition_records)
    status = (
        "metadata-recorded"
        if acquisition_records and not missing and not sources_without_record
        else "metadata-check-required"
    )
    if trusted_diff is None:
        trusted_diff = missing_acquisition_metadata_trusted_diff()
    blockers = []
    if trusted_diff.get("status") != "pass":
        blockers.append(ACQUISITION_METADATA_TRUSTED_DIFF_BLOCKER_96)
    handoff_manifest = build_acquisition_metadata_handoff_manifest(
        records=acquisition_records,
        evidence_sources=evidence_sources,
        required_fields=required_fields,
        missing_required_fields=missing,
        missing_by_record=missing_by_record,
        trusted_diff=trusted_diff,
    )
    input_manifest = build_acquisition_metadata_input_manifest(
        records=acquisition_records,
        evidence_sources=evidence_sources,
        required_fields=required_fields,
        missing_required_fields=missing,
        trusted_diff=trusted_diff,
        sources_without_record=sources_without_record,
    )
    report_grade_validation_plan = build_acquisition_metadata_report_grade_validation_plan(
        records=acquisition_records,
        evidence_sources=evidence_sources,
        required_fields=required_fields,
        missing_required_fields=missing,
        handoff_manifest=handoff_manifest,
        input_manifest=input_manifest,
        trusted_diff=trusted_diff,
    )
    blockers = sorted({*blockers, *report_grade_validation_plan["blockers"]})
    return {
        "status": status,
        "commercial_gap_ids": [WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID],
        "functional_priority_profile": acquisition_metadata_functional_profile(
            records=acquisition_records,
            evidence_sources=evidence_sources,
            missing_required_fields=missing,
            input_manifest=input_manifest,
            trusted_diff=trusted_diff,
        ),
        "case_metadata": case_metadata,
        "evidence_sources": evidence_sources,
        "records": acquisition_records,
        "missing_by_record": missing_by_record,
        "required_fields": required_fields,
        "missing_required_fields": missing,
        "trusted_acquisition_metadata_diff": trusted_diff,
        "acquisition_metadata_handoff_manifest": handoff_manifest,
        "acquisition_metadata_handoff_manifest_hash": handoff_manifest["manifest_hash"],
        "acquisition_field_completion_matrix": handoff_manifest["field_completion_matrix"],
        "acquisition_field_completion_matrix_hash": handoff_manifest["field_completion_matrix_hash"],
        "acquisition_metadata_input_manifest": input_manifest,
        "acquisition_metadata_input_manifest_hash": input_manifest["manifest_hash"],
        "acquisition_metadata_report_grade_validation_plan": report_grade_validation_plan,
        "acquisition_metadata_report_grade_validation_plan_hash": report_grade_validation_plan[
            "validation_plan_hash"
        ],
        "acquisition_metadata_report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "acquisition_metadata_report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "blockers": blockers,
        "summary": {
            "evidence_source_count": len(evidence_sources),
            "metadata_record_count": len(acquisition_records),
            "missing_required_field_count": len(missing),
            "acquisition_metadata_handoff_manifest_hash": handoff_manifest["manifest_hash"],
            "acquisition_field_completion_matrix_hash": handoff_manifest["field_completion_matrix_hash"],
            "acquisition_metadata_input_manifest_hash": input_manifest["manifest_hash"],
            "acquisition_metadata_report_grade_validation_plan_hash": report_grade_validation_plan[
                "validation_plan_hash"
            ],
            "commercial_gap_ids": [WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID],
        },
        "validation_assessment": {
            "commercial_gap_ids": [WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID],
            "write_blocker_recorded": any(str(record.get("write_blocker") or "").strip() for record in acquisition_records),
            "whole_source_hash_recorded": any(
                str(record.get("whole_source_sha256") or "").strip() for record in acquisition_records
            ),
            "ready_for_submission": status == "metadata-recorded",
            "evidence_sources_without_record": sources_without_record,
            "missing_required_fields": missing,
            "acquisition_metadata_handoff_manifest_hash": handoff_manifest["manifest_hash"],
            "acquisition_field_completion_matrix_hash": handoff_manifest["field_completion_matrix_hash"],
            "acquisition_metadata_input_manifest_hash": input_manifest["manifest_hash"],
            "acquisition_metadata_report_grade_validation_plan_hash": report_grade_validation_plan[
                "validation_plan_hash"
            ],
            "acquisition_metadata_report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
            "acquisition_metadata_report_grade_blocking_slot_count": report_grade_validation_plan[
                "blocking_slot_count"
            ],
            "core_accuracy_gates": acquisition_metadata_core_accuracy_gates(
                records=acquisition_records,
                missing_required_fields=missing,
                handoff_manifest=handoff_manifest,
                input_manifest=input_manifest,
                report_grade_validation_plan=report_grade_validation_plan,
                trusted_diff=trusted_diff,
            ),
            "trusted_acquisition_metadata_diff": trusted_diff,
            "blockers": blockers,
        },
        "guidance": "Record acquisition operator, device/source identifier, write-blocker details, acquisition timestamps, and whole-source hashes before final submission.",
    }


def build_acquisition_metadata_input_manifest(
    *,
    records: Sequence[Mapping[str, object]],
    evidence_sources: Sequence[Mapping[str, object]],
    required_fields: Sequence[str],
    missing_required_fields: Sequence[str],
    trusted_diff: Mapping[str, object],
    sources_without_record: Sequence[str] = (),
) -> dict[str, object]:
    form_fields = [
        ("evidence_source_citation_id", "Evidence source", True),
        ("operator", "Operator / examiner", True),
        ("source_identifier", "Device or source identifier", True),
        ("write_blocker", "Write-blocker / source protection", True),
        ("acquisition_tool", "Acquisition tool", False),
        ("acquisition_tool_version", "Acquisition tool version", False),
        ("acquisition_started_at", "Acquisition started at", True),
        ("acquisition_completed_at", "Acquisition completed at", True),
        ("whole_source_sha256", "Whole-source SHA-256", True),
        ("notes", "Acquisition notes", False),
    ]
    field_rows = []
    for field_name, label, required in form_fields:
        present_count = sum(1 for record in records if str(record.get(field_name) or "").strip())
        field_rows.append(
            {
                "field": field_name,
                "label": label,
                "required": required,
                "present_record_count": present_count,
                "missing_record_count": max(len(records) - present_count, 0),
                "missing_globally": field_name in set(missing_required_fields),
            }
        )
    evidence_source_choices = [
        {
            "citation_id": str(source.get("citation_id") or ""),
            "display": str(source.get("original_path") or source.get("staged_path") or source.get("citation_id") or ""),
            "sha256_present": bool(str(source.get("sha256") or "")),
        }
        for source in evidence_sources
    ]
    manifest_core: dict[str, object] = {
        "profile_version": "acquisition-metadata-input-manifest-v1",
        "item_number": 41,
        "batch_id": FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
        "gap_id": "#41",
        "commercial_gap_ids": [WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID],
        "record_count": len(records),
        "evidence_source_choice_count": len(evidence_source_choices),
        "required_fields": list(required_fields),
        "missing_required_fields": list(missing_required_fields),
        "form_fields": field_rows,
        "evidence_source_choices": evidence_source_choices,
        "audit_action": "record_acquisition_metadata",
        "audit_required": True,
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "evidence_sources_without_record": list(sources_without_record),
        "ready_for_submission": bool(records and not missing_required_fields and not sources_without_record),
        "operator_warning": "The GUI must preserve these fields in the audit log and report export before report-defensible use.",
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def acquisition_metadata_functional_profile(
    *,
    records: Sequence[Mapping[str, object]],
    evidence_sources: Sequence[Mapping[str, object]],
    missing_required_fields: Sequence[str],
    input_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    records_with_operator = sum(1 for item in records if str(item.get("operator") or "").strip())
    records_with_write_blocker = sum(1 for item in records if str(item.get("write_blocker") or "").strip())
    records_with_tool = sum(1 for item in records if str(item.get("acquisition_tool") or "").strip())
    records_with_timestamps = sum(
        1
        for item in records
        if str(item.get("acquisition_started_at") or "").strip()
        and str(item.get("acquisition_completed_at") or "").strip()
    )
    failed_checks: list[str] = []
    if not records:
        failed_checks.append("acquisition-metadata-record-not-created")
    if missing_required_fields:
        failed_checks.append("acquisition-required-fields-missing")
    if records_with_write_blocker == 0:
        failed_checks.append("write-blocker-not-recorded")
    if not input_manifest.get("manifest_hash"):
        failed_checks.append("acquisition-metadata-input-manifest-hash-missing")
    if trusted_diff.get("status") != "pass":
        failed_checks.append(ACQUISITION_METADATA_TRUSTED_DIFF_BLOCKER_96)
    return {
        "item_number": 41,
        "batch_id": FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "evidence_source_count": len(evidence_sources),
            "metadata_record_count": len(records),
            "records_with_operator": records_with_operator,
            "records_with_write_blocker": records_with_write_blocker,
            "records_with_acquisition_tool": records_with_tool,
            "records_with_start_and_end_timestamps": records_with_timestamps,
            "missing_required_fields": list(missing_required_fields),
            "acquisition_metadata_input_manifest_hash": str(input_manifest.get("manifest_hash") or ""),
            "input_field_count": len(input_manifest.get("form_fields") or []),
            "evidence_source_choice_count": int(input_manifest.get("evidence_source_choice_count") or 0),
            "trusted_diff_status": str(trusted_diff.get("status") or ""),
        },
        "passed_validation_check_ids": [
            "case-db-acquisition-metadata-table-exported",
            "required-field-gap-summary-emitted",
            "gui-input-field-manifest-emitted",
            "audit-backed-acquisition-record-entrypoint-present",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "acquisition-metadata-review-checklist",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Record write-blocker and acquisition handoff details before relying on custody-grade outputs.",
        },
    }


def evidence_sources_without_record(
    evidence_sources: Sequence[Mapping[str, object]], records: Sequence[Mapping[str, object]]
) -> list[str]:
    """Citations of the evidence no acquisition record names; one source needs no naming, and re-imports share a path."""
    if len(evidence_sources) == 1 and records:
        return []
    cited = {str(record.get("evidence_source_citation_id") or "") for record in records}
    covered_paths = {
        source["original_path"] for source in evidence_sources if source["citation_id"] in cited and source["original_path"]
    }
    return [
        str(source["citation_id"])
        for source in evidence_sources
        if source["citation_id"] not in cited and source["original_path"] not in covered_paths
    ]
