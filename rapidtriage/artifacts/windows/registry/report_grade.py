"""Validation matrices, accuracy gates and report-grade readiness of registry rows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ....core.forensic_accuracy import build_accuracy_gate
from ....core.report_grade import as_mapping
from .constants import (
    MAX_HIVE_STRING_SCAN_BYTES,
    PARSER_VERSION,
    REGISTRY_REPORT_GRADE_BLOCKERS,
)


def matrix_ids(validation_matrix: Sequence[Mapping[str, object]], *, passed: bool) -> list[str]:
    """Ids of the validation checks that passed (or failed), in matrix order; ``passed: None`` was not checked."""
    return [str(item.get("id")) for item in validation_matrix if item.get("passed") is not None and bool(item["passed"]) is passed]


def registry_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    """Accuracy gate of commercial gap #5 (deleted cells) for one recovery row."""
    passed_ids = set(matrix_ids(details["validation_matrix"], passed=True))
    evidence_refs = [f"source_path:{details['source_path']}", f"cell_offset:{details['cell_offset']}"]
    source_sha256 = details["source_hashes"].get("sha256")
    if source_sha256:
        evidence_refs.append(f"source_sha256:{source_sha256}")
    recovery_evidence = details["recovery_evidence"]
    checks: list[str] = []
    if recovery_evidence["positive_size_free_cell"] or "deleted-value-cell" in passed_ids:
        checks.append("positive-size free-cell validation")
    if details.get("parent_key_confidence") == "key-value-list" or "parent-key-link" in passed_ids:
        checks.append("parent-key confirmation")
    if details.get("decoded_data_preview") or "value-type-present" in passed_ids:
        checks.append("data-type and data-length plausibility")
    checks.append("allocator-state evidence")
    checks.append("allocator reportability context")
    if recovery_evidence["allocator_neighbor_context"]:
        checks.append("allocator neighbor context")
    checks.append("stable recovery identity hash")
    if details["transaction_log_evidence"].get("status"):
        checks.append("transaction-log context disclosure")
    checks.append("reportability blocked until independent confirmation")
    return [build_accuracy_gate(5, satisfied_checks=checks, evidence_refs=evidence_refs)]


def registry_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    validation_matrix = details["validation_matrix"]
    report_grade = details["report_grade_assessment"]
    recovery_profile = details["recovery_profile"]
    recovery_identity_profile = details["recovery_identity_profile"]
    transaction_log_evidence = details["transaction_log_evidence"]
    replay_validation_profile = as_mapping(transaction_log_evidence.get("replay_validation_profile"))
    return {
        "batch_id": "commercial-uplift-001-005",
        "item_numbers": [5],
        "implementation_track": "native-parser-depth",
        "objective": (
            "Expose registry key-tree and deleted-cell validation evidence directly on native rows so "
            "analysts can distinguish allocated key reconstruction from recovery candidates."
        ),
        "source_refs": [
            f"source_path:{details['source_path']}",
            f"cell_offset:{details['cell_offset']}",
            f"source_sha256:{details['source_hashes'].get('sha256', '')}",
        ],
        "passed_validation_matrix_ids": matrix_ids(validation_matrix, passed=True),
        "failed_validation_matrix_ids": matrix_ids(validation_matrix, passed=False),
        "recovery_profile_version": recovery_profile["profile_version"],
        "recovery_identity_hash": recovery_identity_profile["identity_hash"],
        "recovery_identity_profile_version": recovery_identity_profile["profile_version"],
        "allocator_context_hash": recovery_identity_profile["allocator_context_hash"],
        "allocator_neighbor_context_hash": recovery_identity_profile["allocator_neighbor_context_hash"],
        "recovery_reportability_decision": dict(recovery_profile["reportability_decision"]),
        "transaction_log_status": str(transaction_log_evidence.get("status") or ""),
        "transaction_replay_validation": {
            "status": str(replay_validation_profile.get("validation_status") or "not-attached"),
            "profile_hash": str(transaction_log_evidence.get("replay_validation_profile_hash") or ""),
            "recognized_replay_input_count": int(
                replay_validation_profile.get("recognized_replay_input_count") or 0
            ),
            "complete_log_pair_present": bool(replay_validation_profile.get("complete_log_pair_present")),
            "ready_for_internal_replay_preflight": bool(
                replay_validation_profile.get("ready_for_internal_replay_preflight")
            ),
            "blockers": list(replay_validation_profile.get("blockers") or []),
        },
        "key_tree_diff": {
            "status": "not-attached",
            "trusted_tool": "",
            "matched_count": 0,
            "mismatch_count": 0,
            "missing_in_trusted_count": 0,
            "extra_in_trusted_count": 0,
            "commercial_grade_evidence": False,
        },
        "deleted_cell_diff": {
            "status": "not-attached",
            "oracle": "",
            "matched_count": 0,
            "mismatch_count": 0,
            "missing_in_oracle_count": 0,
            "extra_in_oracle_count": 0,
            "commercial_grade_evidence": False,
        },
        "report_grade_status": report_grade["status"],
        "commercial_blockers": list(report_grade["blockers"]),
        "commercial_blocker_analysis": registry_commercial_blocker_analysis(report_grade["blockers"]),
        # WHY: these rows come from iter_registry_free_cell_candidates, a whole-hive hbin walk with no byte or record
        # cap (hive.py), so the evidence must not cite the 16 MiB / 500-record limits of the old cells.py scanner.
        "large_data_controls": {
            "bounded_cell_scan_bytes": None,
            "bounded_string_scan_bytes": MAX_HIVE_STRING_SCAN_BYTES,
            "cell_record_limit": None,
            "max_cell_size_bytes": None,
            "reader": "native-whole-hive-hbin-walk",
            "transaction_log_replay_required_for_commercial_claims": True,
        },
        "next_internal_step": (
            "Add transaction-log replay detection, full binary value decoding, and second-parser offset "
            "diff fixtures before removing registry commercial blockers."
        ),
        "external_evidence_required": True,
    }


def registry_native_depth_readiness_profile(
    *,
    artifact_scope: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Parser-depth readiness of one deleted-cell recovery row."""
    validation_matrix = details["validation_matrix"]
    report_grade = details["report_grade_assessment"]
    transaction_log_evidence = details["transaction_log_evidence"]
    recovery_profile = details["recovery_profile"]
    replay_validation_profile = as_mapping(transaction_log_evidence.get("replay_validation_profile"))
    decoded_components = registry_depth_components(details, transaction_log_evidence)
    total_components = len(decoded_components)
    decoded_count = sum(1 for value in decoded_components.values() if value)
    return {
        "profile_version": "registry-native-depth-readiness-v1",
        "parser_version": PARSER_VERSION,
        "family": "deleted-cell",
        "artifact_scope": artifact_scope,
        "commercial_grade_ready": False,
        "report_grade_ready": report_grade["report_grade_ready"],
        "status": "triage-depth-improved-report-grade-blocked",
        "depth_score": round(decoded_count / total_components, 3),
        "decoded_component_count": decoded_count,
        "total_component_count": total_components,
        "decoded_components": decoded_components,
        "validation_summary": {
            "passed_ids": matrix_ids(validation_matrix, passed=True),
            "failed_ids": matrix_ids(validation_matrix, passed=False),
            "transaction_log_status": str(transaction_log_evidence.get("status") or "unknown"),
            "transaction_log_replay_applied": bool(transaction_log_evidence.get("transaction_log_replay_applied")),
            "transaction_replay_validation_status": str(
                replay_validation_profile.get("validation_status") or ""
            ),
            "transaction_replay_validation_hash": str(
                transaction_log_evidence.get("replay_validation_profile_hash") or ""
            ),
            "recovery_validation_status": recovery_profile["independent_validation_status"],
        },
        "source_citation_requirements": [
            "source_path",
            "source_sha256",
            "parser_version",
            "hive_name",
            "cell_offset",
            "key_path_or_value_name",
            "transaction_log_status",
            "validation_status",
        ],
        "source_provenance": {
            "source_path": details["source_path"],
            "source_sha256": details["source_hashes"].get("sha256", ""),
            "hive_name": details["hive_name"],
            "hive_hint": details["hive_hint"],
            "cell_offset": details["cell_offset"],
            "key_path": str(details.get("key_path_candidate") or ""),
            "value_name": str(details.get("name") or ""),
        },
        "registry_subkey_list_profile": {},
        "registry_value_list_profile": {},
        "registry_key_tree_reconstruction_profile": {},
        "blockers": list(report_grade["blockers"]),
        "next_internal_actions": [
            "Implement LOG1/LOG2 transaction replay or attach explicit absence proof.",
            "Diff key paths/value ownership/deleted-cell offsets against RECmd or Registry Explorer output.",
            "Validate deleted/free cells against known-answer allocated, deleted, overwritten, and false-positive hive fixtures.",
            "Decode binary value/security descriptor structures before report-grade claims.",
        ],
        "analyst_warning": (
            "Use registry rows as source-linked triage/review pivots until transaction replay, trusted parser diff, "
            "and deleted-cell corpus evidence are attached."
        ),
    }


def registry_depth_components(
    details: Mapping[str, object],
    transaction_log_evidence: Mapping[str, object],
) -> dict[str, bool]:
    return {
        "regf_header": True,
        "hbin_cell_walk": True,
        "deleted_free_cell_candidate_labeling": details["allocation_status"] == "free-or-deleted-candidate",
        "cell_signature_confirmed": True,
        "parent_or_path_context": bool(details.get("parent_key_path_candidate") or details.get("key_path_candidate")),
        "inline_value_preview": bool(details.get("decoded_data_preview")),
        "recovery_reportability_decision": True,
        "transaction_log_context_recorded": bool(transaction_log_evidence.get("status")),
        "transaction_log_replay": bool(transaction_log_evidence.get("transaction_log_replay_applied")),
        "trusted_deleted_cell_diff": False,
    }


def registry_commercial_blocker_analysis(blockers: Sequence[object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for raw in blockers:
        blocker = str(raw)
        if "independent" in blocker or "corpus" in blocker or "validation-required" in blocker:
            category = "external_validation"
            owner = "operator-or-independent-validator"
            next_step = "Attach real hive corpus, transaction-log context, second-parser diff output, and reviewer signoff."
        elif "transaction-log" in blocker:
            category = "internal_implementation"
            owner = "engineering"
            next_step = "Implement LOG1/LOG2 transaction-log discovery/replay evidence and fixture-backed pass/fail checks."
        elif "binary-value" in blocker or "security-descriptor" in blocker:
            category = "internal_implementation"
            owner = "engineering"
            next_step = "Decode the native value/security structure with offset-preserving tests before changing reportability."
        elif "large" in blocker or "bounded" in blocker:
            category = "large_data_proof"
            owner = "engineering-plus-benchmark-lab"
            next_step = "Run large hive benchmark corpus with memory and cursor evidence."
        else:
            category = "internal_implementation"
            owner = "engineering"
            next_step = "Reduce parser-depth blocker with source-offset-preserving implementation and fixture coverage."
        rows.append(
            {
                "blocker": blocker,
                "category": category,
                "owner": owner,
                "next_step": next_step,
            }
        )
    return rows


def registry_key_tree_validation_matrix(
    key_node: Mapping[str, object],
    path_confidence: str,
    hive_valid: bool,
) -> list[dict[str, object]]:
    """Checks of one recovered key; a free cell has no resolved lists, backlinks or replay context."""
    return [
        {
            "id": "regf-header",
            "label": "Registry hive header",
            "passed": hive_valid,
            "severity": "critical",
            "detail": "Hive begins with a valid regf header.",
        },
        {
            "id": "allocated-key-cell",
            "label": "Allocated key cell",
            "passed": key_node.get("allocation_status") == "allocated",
            "severity": "high",
            "detail": str(key_node.get("allocation_status") or ""),
        },
        {
            "id": "parent-chain",
            "label": "Parent-chain path reconstruction",
            "passed": path_confidence == "parent-chain",
            "severity": "high",
            "detail": path_confidence,
        },
        {
            "id": "root-reachability",
            "label": "Root-cell reachability",
            "passed": None,
            "severity": "high",
            "detail": "not-checked: the lists and links of a free cell are not resolved",
        },
        {
            "id": "child-parent-backlinks",
            "label": "Child parent backlinks",
            "passed": None,
            "severity": "medium",
            "detail": "not-checked: the lists and links of a free cell are not resolved",
        },
        {
            "id": "subkey-list-resolution",
            "label": "Subkey list resolution",
            "passed": None,
            "severity": "medium",
            "detail": "not-checked: the lists and links of a free cell are not resolved",
        },
        {
            "id": "value-list-resolution",
            "label": "Value list resolution",
            "passed": None,
            "severity": "medium",
            "detail": "not-checked: the lists and links of a free cell are not resolved",
        },
        {
            "id": "last-write-timestamp",
            "label": "Last-write timestamp",
            "passed": bool(key_node.get("last_written_at")),
            "severity": "medium",
            "detail": str(key_node.get("last_written_at") or ""),
        },
        {
            "id": "transaction-log-context-recorded",
            "label": "Transaction-log context recorded",
            "passed": False,
            "severity": "medium",
            "detail": "unknown",
        },
    ]


def registry_value_recovery_validation_matrix(
    value_cell: Mapping[str, object],
    parent_confidence: str,
    has_parent_path: bool,
    has_decoded_preview: bool,
    hive_valid: bool,
) -> list[dict[str, object]]:
    return [
        {
            "id": "regf-header",
            "label": "Registry hive header",
            "passed": hive_valid,
            "severity": "critical",
            "detail": "Hive begins with a valid regf header.",
        },
        {
            "id": "deleted-value-cell",
            "label": "Deleted/free value cell",
            "passed": value_cell.get("allocation_status") == "free-or-deleted-candidate",
            "severity": "critical",
            "detail": str(value_cell.get("allocation_status") or ""),
        },
        {
            "id": "parent-key-link",
            "label": "Parent key link",
            "passed": has_parent_path and parent_confidence == "key-value-list",
            "severity": "high",
            "detail": parent_confidence,
        },
        {
            "id": "value-type-present",
            "label": "Value type present",
            "passed": str(value_cell.get("value_type") or "") != "",
            "severity": "medium",
            "detail": str(value_cell.get("value_type") or ""),
        },
        {
            "id": "data-preview",
            "label": "Data preview",
            "passed": has_decoded_preview,
            "severity": "medium",
            "detail": "inline-or-bounded-data" if has_decoded_preview else "not-decoded",
        },
    ]


def registry_report_grade_assessment(
    validation_matrix: Sequence[Mapping[str, object]],
    *,
    extra_blockers: Sequence[str],
) -> dict[str, object]:
    """Report-grade status of one recovery row: always blocked until independently validated."""
    failed = matrix_ids(validation_matrix, passed=False)
    blockers = {
        *REGISTRY_REPORT_GRADE_BLOCKERS,
        *(f"validation-check-failed:{item}" for item in failed),
        *extra_blockers,
        "registry-native-validation-required",
        "deleted-or-free-cell-independent-validation-required",
    }
    return {
        "report_grade_ready": False,
        "status": "recovery-candidate-validation-required",
        "blockers": sorted(blockers),
        "validated_strengths": matrix_ids(validation_matrix, passed=True),
        "commercial_gap_ids": ["#5"],
        "next_validation_step": (
            "Validate important registry key/value testimony with transaction logs, hive allocator context, "
            "and a second parser before treating native rows as report-grade evidence."
        ),
    }


def registry_key_tree_confidence(key_node: Mapping[str, object], path_confidence: str, hive_valid: bool) -> float:
    score = 0.42 if hive_valid else 0.2
    if key_node.get("allocation_status") == "allocated":
        score += 0.12
    if key_node.get("last_written_at"):
        score += 0.08
    if path_confidence == "parent-chain":
        score += 0.18
    if key_node.get("value_count"):
        score += 0.05
    return min(0.82, round(score, 2))
