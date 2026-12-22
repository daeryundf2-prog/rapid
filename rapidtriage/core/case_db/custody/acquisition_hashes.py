"""Acquisition hash inventory: rows, manifest and validation plan."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping, Sequence

from ..constants import (
    ACQUISITION_HASH_GAP_ID,
    ACQUISITION_HASH_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    ACQUISITION_HASH_TRUSTED_DIFF_BLOCKER_87,
    FORENSIC_INTEGRITY_BATCH_ID,
)
from ..helpers import optional_int, stable_payload_sha256
from ..trusted_diffs import (
    acquisition_hash_core_accuracy_gates,
    missing_integrity_trusted_diff,
)


def attach_acquisition_hash_row_hash(row: Mapping[str, object]) -> dict[str, object]:
    output = dict(row)
    hash_values = row.get("hashes") if isinstance(row.get("hashes"), Mapping) else {}
    hash_core = {
        "citation_id": str(row.get("citation_id") or ""),
        "target_type": str(row.get("target_type") or ""),
        "target_id": str(row.get("target_id") or ""),
        "hash_scope": str(row.get("hash_scope") or ""),
        "path": str(row.get("path") or ""),
        "display_name": str(row.get("display_name") or ""),
        "size_bytes": row.get("size_bytes"),
        "hashes": {str(key): str(value) for key, value in sorted(hash_values.items())},
        "hash_status": str(row.get("hash_status") or ""),
        "missing_hash_warning": bool(row.get("missing_hash_warning")),
        "calculated_at": str(row.get("calculated_at") or ""),
    }
    output["acquisition_hash_row_hash"] = hashlib.sha256(
        json.dumps(hash_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return output


def build_acquisition_hash_manifest(hashes: Sequence[Mapping[str, object]]) -> dict[str, object]:
    algorithm_coverage = {"md5": 0, "sha1": 0, "sha256": 0, "other": 0}
    missing_hash_warning_count = 0
    evidence_source_count = 0
    for item in hashes:
        if item.get("target_type") == "evidence_source":
            evidence_source_count += 1
        values = item.get("hashes") if isinstance(item.get("hashes"), Mapping) else {}
        if not values:
            missing_hash_warning_count += 1
            continue
        normalized_algorithms = {str(key).lower() for key in values}
        if "sha256" not in normalized_algorithms:
            missing_hash_warning_count += 1
        for algorithm in normalized_algorithms:
            if algorithm in algorithm_coverage:
                algorithm_coverage[algorithm] += 1
            else:
                algorithm_coverage["other"] += 1
    inventory_matrix = build_acquisition_hash_inventory_matrix(hashes, algorithm_coverage=algorithm_coverage)
    manifest_core = {
        "profile_version": "acquisition-hash-manifest-v1",
        "item_number": 87,
        "hash_record_count": len(hashes),
        "evidence_source_count": evidence_source_count,
        "hash_row_hashes": [str(item.get("acquisition_hash_row_hash") or "") for item in hashes],
        "citation_ids": sorted(str(item.get("citation_id") or "") for item in hashes if item.get("citation_id")),
        "algorithm_coverage": algorithm_coverage,
        "hash_inventory_matrix": inventory_matrix,
        "hash_inventory_matrix_hash": inventory_matrix["matrix_hash"],
        "missing_hash_warning_count": missing_hash_warning_count,
        "commercial_gap_ids": [ACQUISITION_HASH_GAP_ID],
        "commercial_claim_allowed": False,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def build_acquisition_hash_inventory_matrix(
    hashes: Sequence[Mapping[str, object]],
    *,
    algorithm_coverage: Mapping[str, int],
) -> dict[str, object]:
    rows = []
    for item in hashes:
        hash_values = item.get("hashes") if isinstance(item.get("hashes"), Mapping) else {}
        row = {
            "citation_id": str(item.get("citation_id") or ""),
            "target_type": str(item.get("target_type") or ""),
            "target_id": str(item.get("target_id") or ""),
            "hash_scope": str(item.get("hash_scope") or ""),
            "path_present": bool(item.get("path")),
            "size_present": item.get("size_bytes") is not None,
            "sha256_present": bool(hash_values.get("sha256")),
            "algorithm_count": len(hash_values),
            "hash_status": str(item.get("hash_status") or ""),
            "missing_hash_warning": bool(item.get("missing_hash_warning")),
            "row_hash_present": bool(item.get("acquisition_hash_row_hash")),
        }
        rows.append({**row, "row_hash": stable_payload_sha256(row)})
    matrix_core = {
        "profile_version": "acquisition-hash-inventory-matrix-v1",
        "item_number": 87,
        "hash_record_count": len(rows),
        "algorithm_coverage": dict(algorithm_coverage),
        "rows": rows,
        "all_rows_have_hash_material": bool(rows) and all(row["algorithm_count"] > 0 for row in rows),
        "all_evidence_sources_have_sha256": all(
            row["sha256_present"] for row in rows if row["target_type"] == "evidence_source"
        ),
    }
    return {**matrix_core, "matrix_hash": stable_payload_sha256(matrix_core)}


def build_acquisition_hash_report_grade_validation_plan(
    *,
    hashes: Sequence[Mapping[str, object]],
    acquisition_hash_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    matrix = acquisition_hash_manifest.get("hash_inventory_matrix")
    inventory_matrix = matrix if isinstance(matrix, Mapping) else {}
    algorithm_coverage = acquisition_hash_manifest.get("algorithm_coverage")
    algorithm_coverage = algorithm_coverage if isinstance(algorithm_coverage, Mapping) else {}
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    evidence_source_hashes = sum(1 for item in hashes if item.get("target_type") == "evidence_source")
    rows_with_hash_values = sum(1 for item in hashes if isinstance(item.get("hashes"), Mapping) and item.get("hashes"))
    rows_with_sha256 = sum(
        1
        for item in hashes
        if isinstance(item.get("hashes"), Mapping)
        and any(str(algorithm).lower() == "sha256" for algorithm in item.get("hashes", {}))
    )
    rows_with_timestamp = sum(1 for item in hashes if item.get("calculated_at"))
    rows_with_row_hash = sum(1 for item in hashes if item.get("acquisition_hash_row_hash"))
    ready_slots = [
        {
            "slot_id": "acquisition-hash-record-inventory",
            "status": "complete",
            "evidence": {
                "hash_record_count": len(hashes),
                "evidence_source_hash_count": evidence_source_hashes,
                "rows_with_hash_values": rows_with_hash_values,
            },
        },
        {
            "slot_id": "acquisition-hash-algorithm-coverage",
            "status": "complete",
            "evidence": dict(algorithm_coverage),
        },
        {
            "slot_id": "acquisition-hash-row-hashes",
            "status": "complete",
            "evidence": {
                "row_hash_count": rows_with_row_hash,
                "hash_row_hash_count": len(acquisition_hash_manifest.get("hash_row_hashes") or []),
            },
        },
        {
            "slot_id": "acquisition-hash-manifest",
            "status": "complete",
            "evidence": {
                "manifest_hash": acquisition_hash_manifest.get("manifest_hash"),
                "missing_hash_warning_count": acquisition_hash_manifest.get("missing_hash_warning_count", 0),
            },
        },
        {
            "slot_id": "acquisition-hash-inventory-matrix",
            "status": "complete",
            "evidence": {
                "matrix_hash": acquisition_hash_manifest.get("hash_inventory_matrix_hash"),
                "all_rows_have_hash_material": bool(inventory_matrix.get("all_rows_have_hash_material")),
                "all_evidence_sources_have_sha256": bool(inventory_matrix.get("all_evidence_sources_have_sha256")),
            },
        },
        {
            "slot_id": "acquisition-hash-trusted-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        },
    ]
    blocking_slots: list[dict[str, object]] = []
    if not hashes:
        blocking_slots.append(
            {
                "slot_id": "acquisition-hash-records-present",
                "status": "blocked",
                "blocker": "acquisition-hash-record-inventory-required",
                "required_evidence": "at least one evidence source or generated-output hash row",
            }
        )
    if rows_with_hash_values != len(hashes):
        blocking_slots.append(
            {
                "slot_id": "acquisition-hash-values-complete",
                "status": "blocked",
                "blocker": "source-hash-completeness-required",
                "required_evidence": "hash values for every acquisition hash row",
            }
        )
    if rows_with_sha256 != len(hashes):
        blocking_slots.append(
            {
                "slot_id": "acquisition-sha256-coverage",
                "status": "blocked",
                "blocker": "source-sha256-completeness-required",
                "required_evidence": "SHA-256 coverage for every acquisition hash row",
            }
        )
    if rows_with_timestamp != len(hashes):
        blocking_slots.append(
            {
                "slot_id": "acquisition-hash-timestamps",
                "status": "blocked",
                "blocker": "hash-calculation-timestamp-required",
                "required_evidence": "calculated_at timestamp for every hash row",
            }
        )
    if rows_with_row_hash != len(hashes):
        blocking_slots.append(
            {
                "slot_id": "acquisition-hash-row-digests",
                "status": "blocked",
                "blocker": "acquisition-hash-row-digest-required",
                "required_evidence": "stable row digest for every hash row",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "acquisition-trusted-hash-manifest-diff",
                "status": "external-required",
                "blocker": ACQUISITION_HASH_TRUSTED_DIFF_BLOCKER_87,
                "required_evidence": "trusted acquisition hash manifest diff covering rows, manifest hash, and inventory matrix hash",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "whole-device-acquisition-hash",
                "status": "external-required",
                "blocker": "whole-device-acquisition-hash-required",
                "required_evidence": "source image/device hash captured at acquisition, not only imported file/output hashes",
            },
            {
                "slot_id": "write-blocker-metadata",
                "status": "external-required",
                "blocker": "write-blocker-metadata-required",
                "required_evidence": "write-blocker/source-protection device serial, firmware/version, validation result, and operator",
            },
            {
                "slot_id": "operator-acquisition-log",
                "status": "external-required",
                "blocker": "operator-acquisition-log-required",
                "required_evidence": "operator acquisition log tying source media, time, tool, hash command, and case identifier together",
            },
            {
                "slot_id": "hash-tool-version-capture",
                "status": "external-required",
                "blocker": "hash-tool-version-capture-required",
                "required_evidence": "hashing/imaging tool path, version, command line, and output log for each acquisition hash",
            },
        ]
    )
    plan_core: dict[str, object] = {
        "profile_version": ACQUISITION_HASH_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 87,
        "commercial_gap_ids": [ACQUISITION_HASH_GAP_ID],
        "plan_context": "case-db-report-export",
        "acquisition_hash_manifest_hash": acquisition_hash_manifest.get("manifest_hash"),
        "hash_inventory_matrix_hash": acquisition_hash_manifest.get("hash_inventory_matrix_hash"),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes Case DB acquisition-hash exports auditable, but court/commercial hash claims require original source/device hashes, write-blocker metadata, operator logs, tool-version capture, and trusted-manifest evidence.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def acquisition_hash_workflow_functional_profile(
    *,
    hashes: Sequence[Mapping[str, object]],
    acquisition_hash_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    evidence_source_hashes = sum(1 for item in hashes if item.get("target_type") == "evidence_source")
    rows_with_hash_values = sum(1 for item in hashes if isinstance(item.get("hashes"), Mapping) and item.get("hashes"))
    rows_with_sha256 = sum(
        1
        for item in hashes
        if isinstance(item.get("hashes"), Mapping)
        and any(str(algorithm).lower() == "sha256" for algorithm in item.get("hashes", {}))
    )
    rows_with_timestamp = sum(1 for item in hashes if item.get("calculated_at"))
    rows_with_row_hash = sum(1 for item in hashes if item.get("acquisition_hash_row_hash"))
    failed_checks: list[str] = []
    if not hashes:
        failed_checks.append("acquisition-hash-record-inventory-empty")
    if rows_with_hash_values != len(hashes):
        failed_checks.append("acquisition-hash-value-missing")
    if rows_with_timestamp != len(hashes):
        failed_checks.append("acquisition-hash-timestamp-missing")
    if rows_with_row_hash != len(hashes):
        failed_checks.append("acquisition-hash-row-hash-missing")
    if not acquisition_hash_manifest.get("manifest_hash"):
        failed_checks.append("acquisition-hash-manifest-hash-missing")
    if rows_with_sha256 != len(hashes):
        failed_checks.append("acquisition-sha256-coverage-incomplete")
    if not trusted_diff or trusted_diff.get("status") != "pass":
        failed_checks.append(ACQUISITION_HASH_TRUSTED_DIFF_BLOCKER_87)
    if not report_grade_validation_plan or not report_grade_validation_plan.get("validation_plan_sha256"):
        failed_checks.append("acquisition-hash-report-grade-validation-plan-missing")
    else:
        failed_checks.extend(str(blocker) for blocker in report_grade_validation_plan.get("blockers") or [])
    failed_checks = sorted(dict.fromkeys(failed_checks))
    return {
        "item_number": 87,
        "batch_id": FORENSIC_INTEGRITY_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "hash_record_count": len(hashes),
            "evidence_source_hash_count": evidence_source_hashes,
            "rows_with_hash_values": rows_with_hash_values,
            "rows_with_sha256": rows_with_sha256,
            "rows_with_timestamp": rows_with_timestamp,
            "rows_with_row_hash": rows_with_row_hash,
            "acquisition_hash_manifest_hash": str(acquisition_hash_manifest.get("manifest_hash") or ""),
            "missing_hash_warning_count": acquisition_hash_manifest.get("missing_hash_warning_count", 0),
            "trusted_diff_status": str(trusted_diff.get("status")) if trusted_diff else "missing",
            "acquisition_hash_report_grade_validation_plan_hash": str(
                (report_grade_validation_plan or {}).get("validation_plan_sha256") or ""
            ),
            "report_grade_ready_slot_count": int((report_grade_validation_plan or {}).get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int((report_grade_validation_plan or {}).get("blocking_slot_count") or 0),
        },
        "passed_validation_check_ids": [
            "case-db-acquisition-hash-records-exported",
            "case-db-acquisition-hash-algorithms-exported",
            "case-db-acquisition-hash-row-hashes-exported",
            "case-db-acquisition-hash-manifest-hash-exported",
            "case-db-acquisition-hash-limitations-disclosed",
            "case-db-acquisition-hash-report-grade-validation-plan-exported",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "single-case-acquisition-hash-export",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Attach source acquisition logs, write-blocker metadata, and a trusted acquisition hash manifest diff before report-defensible use.",
        },
    }


def build_acquisition_hash_workflow(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    evidence_rows = connection.execute(
        """
        SELECT citation_id, display_name, original_path, size_bytes, hash_md5, hash_sha1, hash_sha256, added_at
        FROM evidence_source
        WHERE case_id = ?
        ORDER BY id ASC
        """,
        (case_id,),
    ).fetchall()
    hash_rows = connection.execute(
        """
        SELECT citation_id, target_type, target_id, hash_scope, algorithm, value, calculated_at
        FROM hash_record
        WHERE case_id = ?
        ORDER BY id ASC
        """,
        (case_id,),
    ).fetchall()
    hashes = []
    for row in evidence_rows:
        algorithms = {
            "md5": str(row["hash_md5"] or ""),
            "sha1": str(row["hash_sha1"] or ""),
            "sha256": str(row["hash_sha256"] or ""),
        }
        present = {key: value for key, value in algorithms.items() if value}
        hashes.append(
            {
                "citation_id": str(row["citation_id"]),
                "target_type": "evidence_source",
                "target_id": str(row["citation_id"]),
                "path": str(row["original_path"] or ""),
                "display_name": str(row["display_name"] or ""),
                "size_bytes": optional_int(row["size_bytes"]),
                "hashes": present,
                "hash_status": "present" if present else "missing",
                "missing_hash_warning": not present,
                "calculated_at": str(row["added_at"] or ""),
            }
        )
    for row in hash_rows:
        hashes.append(
            {
                "citation_id": str(row["citation_id"]),
                "target_type": str(row["target_type"] or ""),
                "target_id": str(row["target_id"] or ""),
                "hash_scope": str(row["hash_scope"] or ""),
                "hashes": {str(row["algorithm"] or ""): str(row["value"] or "")},
                "calculated_at": str(row["calculated_at"] or ""),
            }
        )
    hashes = [attach_acquisition_hash_row_hash(item) for item in hashes]
    acquisition_manifest = build_acquisition_hash_manifest(hashes)
    acquisition_report_grade_validation_plan = build_acquisition_hash_report_grade_validation_plan(
        hashes=hashes,
        acquisition_hash_manifest=acquisition_manifest,
        trusted_diff=trusted_diff,
    )
    blockers = []
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(ACQUISITION_HASH_TRUSTED_DIFF_BLOCKER_87)
    blockers = sorted({*blockers, *acquisition_report_grade_validation_plan["blockers"]})
    return {
        "status": "case-db-hash-export",
        "commercial_gap_ids": [ACQUISITION_HASH_GAP_ID],
        "summary": {
            "hash_count": len(hashes),
            "evidence_source_hash_count": sum(1 for item in hashes if item.get("target_type") == "evidence_source"),
            "acquisition_hash_manifest_hash": acquisition_manifest["manifest_hash"],
            "missing_hash_warning_count": acquisition_manifest["missing_hash_warning_count"],
            "commercial_gap_ids": [ACQUISITION_HASH_GAP_ID],
        },
        "hashes": hashes,
        "acquisition_hash_manifest": acquisition_manifest,
        "acquisition_hash_report_grade_validation_plan": acquisition_report_grade_validation_plan,
        "acquisition_hash_report_grade_validation_plan_hash": acquisition_report_grade_validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": acquisition_report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": acquisition_report_grade_validation_plan["blocking_slot_count"],
        "functional_priority_profile": acquisition_hash_workflow_functional_profile(
            hashes=hashes,
            acquisition_hash_manifest=acquisition_manifest,
            trusted_diff=trusted_diff,
            report_grade_validation_plan=acquisition_report_grade_validation_plan,
        ),
        "trusted_acquisition_hash_diff": dict(trusted_diff) if trusted_diff else missing_integrity_trusted_diff(
            ACQUISITION_HASH_GAP_ID,
            ACQUISITION_HASH_TRUSTED_DIFF_BLOCKER_87,
            trusted_tool="acquisition-hash-manifest",
        ),
        "core_accuracy_gates": acquisition_hash_core_accuracy_gates(
            hashes=hashes,
            acquisition_hash_manifest=acquisition_manifest,
            trusted_diff=trusted_diff,
            report_grade_validation_plan=acquisition_report_grade_validation_plan,
        ),
        "blockers": blockers,
        "limitations": [
            "Folder evidence hashes describe imported files/outputs when available; whole-device acquisition hashes require acquisition metadata.",
            "Missing hashes should be resolved before court exhibit export.",
        ],
    }
