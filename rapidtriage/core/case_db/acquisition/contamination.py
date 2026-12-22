"""Evidence contamination warnings: checklist, context and validation plan."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    CONTAMINATION_WARNING_REPORT_GRADE_BLOCKERS,
    CONTAMINATION_WARNING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    CONTAMINATION_WARNING_TRUSTED_DIFF_BLOCKER_99,
    EVIDENCE_CONTAMINATION_WARNING_GAP_ID,
    FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
    WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID,
)
from ..helpers import stable_payload_sha256
from ..review import acquisition_metadata_to_dict
from ..trusted_diffs import (
    contamination_warning_core_accuracy_gates,
    missing_contamination_warning_trusted_diff,
)


def attach_contamination_warning_row_hash(warning: Mapping[str, object]) -> dict[str, object]:
    row = dict(warning)
    row["contamination_warning_row_hash"] = stable_payload_sha256(
        {
            "type": row.get("type"),
            "citation_id": row.get("citation_id"),
            "path": row.get("path"),
            "metadata_citation_id": row.get("metadata_citation_id"),
            "write_blocker": row.get("write_blocker"),
        }
    )
    return row


def build_contamination_checklist_manifest(
    *,
    warnings: Sequence[Mapping[str, object]],
    evidence_source_count: int,
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    warning_type_counts: dict[str, int] = {}
    for warning in warnings:
        warning_type = str(warning.get("type") or "")
        warning_type_counts[warning_type] = warning_type_counts.get(warning_type, 0) + 1
    warning_review_matrix = build_contamination_warning_review_matrix(warnings)
    manifest_core = {
        "profile_version": "contamination-checklist-manifest-v1",
        "item_number": 99,
        "evidence_source_count": evidence_source_count,
        "warning_count": len(warnings),
        "warning_type_counts": warning_type_counts,
        "warning_row_hashes": [str(item.get("contamination_warning_row_hash") or "") for item in warnings],
        "warning_review_matrix": warning_review_matrix,
        "warning_review_matrix_hash": warning_review_matrix["matrix_hash"],
        "write_blocker_integration": "not-connected",
        "checks": [
            "rapidtriage-output-inside-evidence-root",
            "staged-output-under-evidence-root",
            "zero-byte-source",
            "source-path-stat-failed",
            "writable-source-permission",
            "acquisition-metadata-missing-for-evidence-source",
            "write-blocker-missing-for-evidence-source",
        ],
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "commercial_gap_ids": [EVIDENCE_CONTAMINATION_WARNING_GAP_ID],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def build_contamination_warning_review_matrix(warnings: Sequence[Mapping[str, object]]) -> dict[str, object]:
    rows = []
    for warning in warnings:
        row_core = {
            "type": str(warning.get("type") or ""),
            "citation_id": str(warning.get("citation_id") or ""),
            "metadata_citation_id": str(warning.get("metadata_citation_id") or ""),
            "path_hash": stable_payload_sha256(str(warning.get("path") or "")),
            "requires_acquisition_review": True,
            "requires_write_blocker_review": str(warning.get("type") or "") in {
                "write-blocker-missing-for-evidence-source",
                "writable-source-permission",
            },
        }
        rows.append({**row_core, "row_hash": stable_payload_sha256(row_core)})
    matrix_core = {
        "profile_version": "contamination-warning-review-matrix-v1",
        "item_number": 99,
        "warning_count": len(warnings),
        "rows": rows,
        "requires_acquisition_review_count": sum(1 for row in rows if row.get("requires_acquisition_review")),
        "requires_write_blocker_review_count": sum(1 for row in rows if row.get("requires_write_blocker_review")),
        "commercial_claim_allowed": False,
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}


def build_contamination_acquisition_context_manifest(
    *,
    evidence_sources: Sequence[Mapping[str, object]],
    metadata_records: Sequence[Mapping[str, object]],
    warnings: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    metadata_by_source = {
        str(record.get("evidence_source_citation_id") or ""): record
        for record in metadata_records
        if str(record.get("evidence_source_citation_id") or "")
    }
    source_rows = []
    missing_metadata_count = 0
    missing_write_blocker_count = 0
    writable_source_count = 0
    warning_by_source: dict[str, list[str]] = {}
    for warning in warnings:
        citation_id = str(warning.get("citation_id") or "")
        warning_by_source.setdefault(citation_id, []).append(str(warning.get("type") or ""))
    for source in evidence_sources:
        citation_id = str(source.get("citation_id") or "")
        metadata = metadata_by_source.get(citation_id, {})
        write_blocker = str(metadata.get("write_blocker") or "")
        source_warnings = warning_by_source.get(citation_id, [])
        if not metadata:
            missing_metadata_count += 1
        if not write_blocker:
            missing_write_blocker_count += 1
        if "writable-source-permission" in source_warnings:
            writable_source_count += 1
        source_rows.append(
            {
                "citation_id": citation_id,
                "original_path": str(source.get("original_path") or ""),
                "staged_path": str(source.get("staged_path") or ""),
                "metadata_citation_id": str(metadata.get("citation_id") or ""),
                "write_blocker_recorded": bool(write_blocker),
                "write_blocker_hash": stable_payload_sha256({"write_blocker": write_blocker}) if write_blocker else "",
                "source_writable_warning": "writable-source-permission" in source_warnings,
                "warning_types": sorted(set(source_warnings)),
            }
        )
    manifest_core: dict[str, object] = {
        "profile_version": "contamination-acquisition-context-manifest-v1",
        "item_number": 43,
        "batch_id": FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
        "gap_id": "#43",
        "commercial_gap_ids": [EVIDENCE_CONTAMINATION_WARNING_GAP_ID, WRITE_BLOCKER_ACQUISITION_METADATA_GAP_ID],
        "evidence_source_count": len(evidence_sources),
        "acquisition_metadata_record_count": len(metadata_records),
        "missing_acquisition_metadata_count": missing_metadata_count,
        "missing_write_blocker_count": missing_write_blocker_count,
        "writable_source_warning_count": writable_source_count,
        "warning_row_hashes": [str(warning.get("contamination_warning_row_hash") or "") for warning in warnings],
        "source_rows": source_rows,
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "commercial_claim_allowed": False,
        "operator_warning": "Writable-source and missing write-blocker findings must be reviewed with acquisition metadata before submission.",
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def build_contamination_report_grade_validation_plan(
    *,
    warnings: Sequence[Mapping[str, object]],
    evidence_source_count: int,
    contamination_manifest: Mapping[str, object],
    acquisition_context_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing")
    warning_row_hashes = [str(warning.get("contamination_warning_row_hash") or "") for warning in warnings]
    ready_slots = [
        {
            "slot_id": "contamination-warning-records",
            "status": "complete",
            "evidence": {
                "warning_count": len(warnings),
                "evidence_source_count": evidence_source_count,
            },
        },
        {
            "slot_id": "contamination-warning-row-hashes",
            "status": "complete",
            "evidence": {
                "warning_row_hash_count": sum(1 for value in warning_row_hashes if value),
                "warning_count": len(warnings),
            },
        },
        {
            "slot_id": "contamination-checklist-manifest",
            "status": "complete",
            "evidence": {"manifest_hash": str(contamination_manifest.get("manifest_hash") or "")},
        },
        {
            "slot_id": "warning-review-matrix",
            "status": "complete",
            "evidence": {
                "matrix_hash": str(contamination_manifest.get("warning_review_matrix_hash") or ""),
                "warning_count": int(
                    (
                        contamination_manifest.get("warning_review_matrix")
                        if isinstance(contamination_manifest.get("warning_review_matrix"), Mapping)
                        else {}
                    ).get("warning_count")
                    or 0
                ),
            },
        },
        {
            "slot_id": "contamination-acquisition-context-manifest",
            "status": "complete",
            "evidence": {
                "manifest_hash": str(acquisition_context_manifest.get("manifest_hash") or ""),
                "missing_write_blocker_count": int(
                    acquisition_context_manifest.get("missing_write_blocker_count") or 0
                ),
            },
        },
        {
            "slot_id": "write-blocker-limitation-disclosure",
            "status": "complete",
            "evidence": {
                "write_blocker_integration": str(contamination_manifest.get("write_blocker_integration") or ""),
                "operator_warning": str(acquisition_context_manifest.get("operator_warning") or ""),
            },
        },
        {
            "slot_id": "trusted-contamination-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str(trusted_diff.get("trusted_tool") or ""),
            },
        },
    ]
    blocking_slots: list[dict[str, object]] = []
    if evidence_source_count == 0:
        blocking_slots.append(
            {
                "slot_id": "evidence-sources-present",
                "status": "blocked",
                "blocker": "evidence-sources-present-required",
                "required_evidence": "at least one evidence source before contamination review",
            }
        )
    if len([value for value in warning_row_hashes if value]) != len(warnings):
        blocking_slots.append(
            {
                "slot_id": "contamination-warning-row-hash-completeness",
                "status": "blocked",
                "blocker": "contamination-warning-row-hash-completeness-required",
                "required_evidence": "row hash for every exported contamination warning",
            }
        )
    if not contamination_manifest.get("manifest_hash") or not contamination_manifest.get("warning_review_matrix_hash"):
        blocking_slots.append(
            {
                "slot_id": "contamination-checklist-manifest-complete",
                "status": "blocked",
                "blocker": "contamination-checklist-manifest-required",
                "required_evidence": "contamination checklist manifest hash and warning-review matrix hash",
            }
        )
    if not acquisition_context_manifest.get("manifest_hash"):
        blocking_slots.append(
            {
                "slot_id": "contamination-acquisition-context-manifest-complete",
                "status": "blocked",
                "blocker": "contamination-acquisition-context-manifest-required",
                "required_evidence": "acquisition-context manifest linking warnings to acquisition metadata/write-blocker fields",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-contamination-checklist-diff",
                "status": "external-required",
                "blocker": CONTAMINATION_WARNING_TRUSTED_DIFF_BLOCKER_99,
                "required_evidence": "trusted contamination checklist diff covering warnings, manifests, review matrix, and acquisition context",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "acquisition-time-mtime-baseline",
                "status": "external-required",
                "blocker": "acquisition-time-mtime-baseline-required",
                "required_evidence": "acquisition-time source mtime baseline and post-run comparison for each evidence source",
            },
            {
                "slot_id": "write-blocker-integration",
                "status": "external-required",
                "blocker": "write-blocker-integration-required",
                "required_evidence": "write-blocker device/log integration proving source media was not writable during acquisition/review",
            },
            {
                "slot_id": "source-read-only-proof",
                "status": "external-required",
                "blocker": "source-read-only-proof-required",
                "required_evidence": "read-only mount/device policy proof for every original evidence source",
            },
            {
                "slot_id": "output-path-policy-enforcement",
                "status": "external-required",
                "blocker": "output-path-policy-enforcement-required",
                "required_evidence": "enforced output path policy preventing generated files under evidence roots",
            },
            {
                "slot_id": "contamination-known-answer-corpus",
                "status": "external-required",
                "blocker": "contamination-known-answer-corpus-required",
                "required_evidence": "known-answer corpus for writable source, output-under-evidence, zero-byte, stat-failure, mtime-change, and missing write-blocker cases",
            },
            {
                "slot_id": "reviewer-signoff-workflow",
                "status": "external-required",
                "blocker": "reviewer-signoff-workflow-required",
                "required_evidence": "analyst/reviewer signoff on contamination warnings before report submission",
            },
        ]
    )
    plan_core: dict[str, object] = {
        "profile_version": CONTAMINATION_WARNING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 99,
        "commercial_gap_ids": [EVIDENCE_CONTAMINATION_WARNING_GAP_ID],
        "plan_context": "case-db-evidence-contamination-validation",
        "warning_count": len(warnings),
        "evidence_source_count": evidence_source_count,
        "contamination_checklist_manifest_hash": str(contamination_manifest.get("manifest_hash") or ""),
        "warning_review_matrix_hash": str(contamination_manifest.get("warning_review_matrix_hash") or ""),
        "contamination_acquisition_context_manifest_hash": str(
            acquisition_context_manifest.get("manifest_hash") or ""
        ),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(CONTAMINATION_WARNING_REPORT_GRADE_BLOCKERS),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes contamination warnings auditable, but commercial claims require acquisition-time mtime baselines, write-blocker integration, source read-only proof, enforced output path policy, trusted checklist diffs, known-answer corpus, and reviewer signoff.",
    }
    return {**plan_core, "validation_plan_hash": stable_payload_sha256(plan_core)}


def build_evidence_contamination_warnings(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    rows = connection.execute(
        """
        SELECT citation_id, original_path, staged_path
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
    metadata_records = [acquisition_metadata_to_dict(row) for row in metadata_rows]
    metadata_by_source = {
        str(record.get("evidence_source_citation_id") or ""): record
        for record in metadata_records
        if str(record.get("evidence_source_citation_id") or "")
    }
    evidence_sources = [
        {
            "citation_id": str(row["citation_id"]),
            "original_path": str(row["original_path"] or ""),
            "staged_path": str(row["staged_path"] or ""),
        }
        for row in rows
    ]
    warnings = []
    for row in rows:
        citation_id = str(row["citation_id"])
        original = Path(str(row["original_path"] or "")).expanduser()
        staged = Path(str(row["staged_path"] or "")).expanduser()
        metadata = metadata_by_source.get(citation_id, {})
        if not metadata:
            warnings.append(
                attach_contamination_warning_row_hash(
                    {
                        "type": "acquisition-metadata-missing-for-evidence-source",
                        "citation_id": citation_id,
                        "path": str(original),
                    }
                )
            )
        elif not str(metadata.get("write_blocker") or "").strip():
            warnings.append(
                attach_contamination_warning_row_hash(
                    {
                        "type": "write-blocker-missing-for-evidence-source",
                        "citation_id": citation_id,
                        "path": str(original),
                        "metadata_citation_id": str(metadata.get("citation_id") or ""),
                    }
                )
            )
        try:
            if original.exists() and os.access(original, os.W_OK):
                warnings.append(
                    attach_contamination_warning_row_hash(
                        {"type": "writable-source-permission", "citation_id": citation_id, "path": str(original)}
                    )
                )
            if original.exists() and original.is_dir() and (original / "rapidtriage-run-summary.json").exists():
                warnings.append(
                    attach_contamination_warning_row_hash(
                        {"type": "rapidtriage-output-inside-evidence-root", "citation_id": citation_id, "path": str(original)}
                    )
                )
            if original.exists() and original.is_dir() and staged.exists() and is_relative_to(staged.resolve(), original.resolve()):
                warnings.append(
                    attach_contamination_warning_row_hash(
                        {"type": "staged-output-under-evidence-root", "citation_id": citation_id, "path": str(staged)}
                    )
                )
            if original.exists() and original.is_file() and original.stat().st_size == 0:
                warnings.append(
                    attach_contamination_warning_row_hash(
                        {"type": "zero-byte-source", "citation_id": citation_id, "path": str(original)}
                    )
                )
        except OSError:
            warnings.append(
                attach_contamination_warning_row_hash(
                    {"type": "source-path-stat-failed", "citation_id": citation_id, "path": str(original)}
                )
            )
    if trusted_diff is None:
        trusted_diff = missing_contamination_warning_trusted_diff()
    blockers = []
    if trusted_diff.get("status") != "pass":
        blockers.append(CONTAMINATION_WARNING_TRUSTED_DIFF_BLOCKER_99)
    contamination_manifest = build_contamination_checklist_manifest(
        warnings=warnings,
        evidence_source_count=len(rows),
        trusted_diff=trusted_diff,
    )
    acquisition_context_manifest = build_contamination_acquisition_context_manifest(
        evidence_sources=evidence_sources,
        metadata_records=metadata_records,
        warnings=warnings,
        trusted_diff=trusted_diff,
    )
    report_grade_validation_plan = build_contamination_report_grade_validation_plan(
        warnings=warnings,
        evidence_source_count=len(rows),
        contamination_manifest=contamination_manifest,
        acquisition_context_manifest=acquisition_context_manifest,
        trusted_diff=trusted_diff,
    )
    blockers = sorted({*blockers, *report_grade_validation_plan["blockers"]})
    return {
        "status": "warnings-present" if warnings else "no-obvious-contamination",
        "commercial_gap_ids": [EVIDENCE_CONTAMINATION_WARNING_GAP_ID],
        "functional_priority_profile": contamination_warning_functional_profile(
            warnings=warnings,
            evidence_source_count=len(rows),
            acquisition_context_manifest=acquisition_context_manifest,
            trusted_diff=trusted_diff,
        ),
        "summary": {
            "warning_count": len(warnings),
            "contamination_checklist_manifest_hash": contamination_manifest["manifest_hash"],
            "warning_review_matrix_hash": contamination_manifest["warning_review_matrix_hash"],
            "contamination_acquisition_context_manifest_hash": acquisition_context_manifest["manifest_hash"],
            "contamination_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
            "contamination_report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
            "contamination_report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
            "commercial_gap_ids": [EVIDENCE_CONTAMINATION_WARNING_GAP_ID],
        },
        "warnings": warnings,
        "contamination_checklist_manifest": contamination_manifest,
        "contamination_checklist_manifest_hash": contamination_manifest["manifest_hash"],
        "warning_review_matrix_hash": contamination_manifest["warning_review_matrix_hash"],
        "contamination_acquisition_context_manifest": acquisition_context_manifest,
        "contamination_acquisition_context_manifest_hash": acquisition_context_manifest["manifest_hash"],
        "contamination_report_grade_validation_plan": report_grade_validation_plan,
        "contamination_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
        "contamination_report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "contamination_report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "trusted_contamination_warning_diff": trusted_diff,
        "blockers": blockers,
        "validation_assessment": {
            "commercial_gap_ids": [EVIDENCE_CONTAMINATION_WARNING_GAP_ID],
            "write_blocker_integration": "not-connected",
            "review_required": bool(warnings),
            "checks": [
                "rapidtriage-output-inside-evidence-root",
                "staged-output-under-evidence-root",
                "zero-byte-source",
                "source-path-stat-failed",
            ],
            "contamination_checklist_manifest_hash": contamination_manifest["manifest_hash"],
            "warning_review_matrix_hash": contamination_manifest["warning_review_matrix_hash"],
            "contamination_acquisition_context_manifest_hash": acquisition_context_manifest["manifest_hash"],
            "contamination_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
            "contamination_report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
            "contamination_report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
            "core_accuracy_gates": contamination_warning_core_accuracy_gates(
                warnings=warnings,
                contamination_manifest=contamination_manifest,
                acquisition_context_manifest=acquisition_context_manifest,
                report_grade_validation_plan=report_grade_validation_plan,
                trusted_diff=trusted_diff,
            ),
            "trusted_contamination_warning_diff": trusted_diff,
            "blockers": blockers,
        },
        "guidance": "Use write-blocked sources and keep RapidTriage outputs outside evidence roots whenever possible.",
    }


def contamination_warning_functional_profile(
    *,
    warnings: Sequence[Mapping[str, object]],
    evidence_source_count: int,
    acquisition_context_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    warning_types = sorted({str(item.get("type") or "") for item in warnings if item.get("type")})
    failed_checks = []
    if warnings:
        failed_checks.append("evidence-contamination-warnings-present")
    if not acquisition_context_manifest.get("manifest_hash"):
        failed_checks.append("contamination-acquisition-context-manifest-hash-missing")
    if trusted_diff.get("status") != "pass":
        failed_checks.append(CONTAMINATION_WARNING_TRUSTED_DIFF_BLOCKER_99)
    return {
        "item_number": 43,
        "batch_id": FUNCTIONAL_DEFENSIBILITY_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "evidence_source_count": evidence_source_count,
            "warning_count": len(warnings),
            "warning_types": warning_types,
            "contamination_acquisition_context_manifest_hash": str(acquisition_context_manifest.get("manifest_hash") or ""),
            "missing_write_blocker_count": int(acquisition_context_manifest.get("missing_write_blocker_count") or 0),
            "writable_source_warning_count": int(acquisition_context_manifest.get("writable_source_warning_count") or 0),
            "checks": [
                "rapidtriage-output-inside-evidence-root",
                "staged-output-under-evidence-root",
                "zero-byte-source",
                "source-path-stat-failed",
                "writable-source-permission",
                "acquisition-metadata-missing-for-evidence-source",
                "write-blocker-missing-for-evidence-source",
            ],
            "trusted_diff_status": str(trusted_diff.get("status") or ""),
        },
        "passed_validation_check_ids": [
            "evidence-root-output-check",
            "staged-output-location-check",
            "zero-byte-source-check",
            "source-stat-failure-check",
            "writable-source-permission-check",
            "acquisition-metadata-write-blocker-context-check",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "evidence-contamination-triage-warning",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Warnings must be cleared or explained before final evidence submission.",
        },
    }


def is_relative_to(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False
