"""Validation matrices, accuracy gates and report-grade readiness of registry rows."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ....core.forensic_accuracy import build_accuracy_gate
from .constants import (
    MAX_HIVE_CELL_RECORDS,
    MAX_HIVE_CELL_SCAN_BYTES,
    MAX_HIVE_CELL_SIZE,
    MAX_HIVE_STRING_SCAN_BYTES,
    PARSER_VERSION,
    REGISTRY_REPORT_GRADE_BLOCKERS,
)


def registry_core_accuracy_gates(
    *,
    gap_ids: Sequence[str],
    validation_matrix: Sequence[Mapping[str, object]],
    details: Mapping[str, object],
) -> list[dict[str, object]]:
    matrix_ids = {
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("passed")
    }
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"cell_offset:{details.get('cell_offset', '')}",
    ]
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    gates: list[dict[str, object]] = []
    if "#4" in gap_ids:
        item4_checks: list[str] = []
        key_tree_diff = (
            details.get("registry_key_tree_diff")
            if isinstance(details.get("registry_key_tree_diff"), Mapping)
            else {}
        )
        if "root-reachability" in matrix_ids:
            item4_checks.append("root-cell reachability")
        if "child-parent-backlinks" in matrix_ids or details.get("parent_link_consistency"):
            item4_checks.append("parent-child backlink consistency")
        if "value-list-resolution" in matrix_ids or details.get("value_list_offset"):
            item4_checks.append("value-list ownership")
        if details.get("last_written_at"):
            item4_checks.append("last-write timestamp preservation")
        if key_tree_diff.get("status") == "pass":
            item4_checks.append("trusted registry key-tree diff pass")
        item4_checks.append("transaction-log replay disclosure")
        gates.append(build_accuracy_gate(4, satisfied_checks=item4_checks, evidence_refs=evidence_refs))
    if "#5" in gap_ids:
        item5_checks: list[str] = []
        deleted_cell_diff = (
            details.get("registry_deleted_cell_diff")
            if isinstance(details.get("registry_deleted_cell_diff"), Mapping)
            else {}
        )
        if details.get("positive_size_free_cell") or "deleted-value-cell" in matrix_ids or "deleted-key-cell" in matrix_ids:
            item5_checks.append("positive-size free-cell validation")
        if details.get("parent_key_confidence") == "key-value-list" or "parent-key-link" in matrix_ids:
            item5_checks.append("parent-key confirmation")
        if details.get("decoded_data_preview") or "value-type-present" in matrix_ids:
            item5_checks.append("data-type and data-length plausibility")
        if details.get("recovery_evidence"):
            item5_checks.append("allocator-state evidence")
        if isinstance(details.get("allocator_context"), Mapping):
            item5_checks.append("allocator reportability context")
        if isinstance(details.get("allocator_neighbor_context"), Mapping) and details["allocator_neighbor_context"]:
            item5_checks.append("allocator neighbor context")
        recovery_identity_profile = (
            details.get("recovery_identity_profile")
            if isinstance(details.get("recovery_identity_profile"), Mapping)
            else {}
        )
        if recovery_identity_profile.get("identity_hash"):
            item5_checks.append("stable recovery identity hash")
        if isinstance(details.get("transaction_log_evidence"), Mapping) and details["transaction_log_evidence"].get("status"):
            item5_checks.append("transaction-log context disclosure")
        if details.get("recovery_profile"):
            item5_checks.append("reportability blocked until independent confirmation")
        if deleted_cell_diff.get("status") == "pass":
            item5_checks.append("trusted deleted-cell offset diff pass")
        gates.append(build_accuracy_gate(5, satisfied_checks=item5_checks, evidence_refs=evidence_refs))
    return gates


def registry_commercial_uplift_evidence(
    *,
    gap_ids: Sequence[str],
    details: Mapping[str, object],
) -> dict[str, object]:
    validation_matrix = (
        details.get("registry_validation_matrix")
        if isinstance(details.get("registry_validation_matrix"), list)
        else []
    )
    report_grade = (
        details.get("registry_report_grade_assessment")
        if isinstance(details.get("registry_report_grade_assessment"), Mapping)
        else {}
    )
    recovery_profile = (
        details.get("recovery_profile")
        if isinstance(details.get("recovery_profile"), Mapping)
        else {}
    )
    recovery_identity_profile = (
        details.get("recovery_identity_profile")
        if isinstance(details.get("recovery_identity_profile"), Mapping)
        else {}
    )
    transaction_log_evidence = (
        details.get("transaction_log_evidence")
        if isinstance(details.get("transaction_log_evidence"), Mapping)
        else {}
    )
    replay_validation_profile = (
        transaction_log_evidence.get("replay_validation_profile")
        if isinstance(transaction_log_evidence.get("replay_validation_profile"), Mapping)
        else {}
    )
    key_tree_diff = (
        details.get("registry_key_tree_diff")
        if isinstance(details.get("registry_key_tree_diff"), Mapping)
        else {}
    )
    deleted_cell_diff = (
        details.get("registry_deleted_cell_diff")
        if isinstance(details.get("registry_deleted_cell_diff"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    passed_matrix = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and item.get("passed")
    ]
    failed_matrix = [
        str(item.get("id"))
        for item in validation_matrix
        if isinstance(item, Mapping) and not item.get("passed")
    ]
    item_numbers = [int(gap_id.lstrip("#")) for gap_id in gap_ids if gap_id.lstrip("#").isdigit()]
    return {
        "batch_id": "commercial-uplift-001-005",
        "item_numbers": item_numbers,
        "implementation_track": "native-parser-depth",
        "objective": (
            "Expose registry key-tree and deleted-cell validation evidence directly on native rows so "
            "analysts can distinguish allocated key reconstruction from recovery candidates."
        ),
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"cell_offset:{details.get('cell_offset', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
        ],
        "passed_validation_matrix_ids": passed_matrix,
        "failed_validation_matrix_ids": failed_matrix,
        "recovery_profile_version": str(recovery_profile.get("profile_version") or ""),
        "recovery_identity_hash": str(recovery_identity_profile.get("identity_hash") or ""),
        "recovery_identity_profile_version": str(recovery_identity_profile.get("profile_version") or ""),
        "allocator_context_hash": str(recovery_identity_profile.get("allocator_context_hash") or ""),
        "allocator_neighbor_context_hash": str(
            recovery_identity_profile.get("allocator_neighbor_context_hash") or ""
        ),
        "recovery_reportability_decision": dict(recovery_profile.get("reportability_decision") or {}),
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
            "status": str(key_tree_diff.get("status") or "not-attached"),
            "trusted_tool": str(key_tree_diff.get("trusted_tool") or ""),
            "matched_count": int(key_tree_diff.get("matched_count") or 0),
            "mismatch_count": int(key_tree_diff.get("mismatch_count") or 0),
            "missing_in_trusted_count": int(key_tree_diff.get("missing_in_trusted_count") or 0),
            "extra_in_trusted_count": int(key_tree_diff.get("extra_in_trusted_count") or 0),
            "commercial_grade_evidence": bool(key_tree_diff.get("commercial_grade_evidence")),
        },
        "deleted_cell_diff": {
            "status": str(deleted_cell_diff.get("status") or "not-attached"),
            "oracle": str(deleted_cell_diff.get("oracle") or ""),
            "matched_count": int(deleted_cell_diff.get("matched_count") or 0),
            "mismatch_count": int(deleted_cell_diff.get("mismatch_count") or 0),
            "missing_in_oracle_count": int(deleted_cell_diff.get("missing_in_oracle_count") or 0),
            "extra_in_oracle_count": int(deleted_cell_diff.get("extra_in_oracle_count") or 0),
            "commercial_grade_evidence": bool(deleted_cell_diff.get("commercial_grade_evidence")),
        },
        "report_grade_status": str(report_grade.get("status") or ""),
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "commercial_blocker_analysis": registry_commercial_blocker_analysis(
            list(report_grade.get("blockers") or [])
        ),
        "large_data_controls": {
            "bounded_cell_scan_bytes": MAX_HIVE_CELL_SCAN_BYTES,
            "bounded_string_scan_bytes": MAX_HIVE_STRING_SCAN_BYTES,
            "cell_record_limit": MAX_HIVE_CELL_RECORDS,
            "max_cell_size_bytes": MAX_HIVE_CELL_SIZE,
            "reader": "bounded-hbin-cell-scan",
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
    family: str,
    artifact_scope: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    validation_matrix = (
        details.get("registry_validation_matrix")
        if isinstance(details.get("registry_validation_matrix"), list)
        else []
    )
    report_grade = (
        details.get("registry_report_grade_assessment")
        if isinstance(details.get("registry_report_grade_assessment"), Mapping)
        else {}
    )
    transaction_log_evidence = (
        details.get("transaction_log_evidence")
        if isinstance(details.get("transaction_log_evidence"), Mapping)
        else details.get("registry_transaction_log_evidence")
        if isinstance(details.get("registry_transaction_log_evidence"), Mapping)
        else {}
    )
    recovery_profile = (
        details.get("recovery_profile")
        if isinstance(details.get("recovery_profile"), Mapping)
        else details.get("registry_recovery_validation_profile")
        if isinstance(details.get("registry_recovery_validation_profile"), Mapping)
        else {}
    )
    replay_validation_profile = (
        transaction_log_evidence.get("replay_validation_profile")
        if isinstance(transaction_log_evidence.get("replay_validation_profile"), Mapping)
        else {}
    )
    decoded_components = registry_depth_components(family, details, transaction_log_evidence, recovery_profile)
    total_components = len(decoded_components)
    decoded_count = sum(1 for value in decoded_components.values() if value)
    blockers = sorted(
        set(str(item) for item in report_grade.get("blockers") or [])
        | set(REGISTRY_REPORT_GRADE_BLOCKERS)
    )
    return {
        "profile_version": "registry-native-depth-readiness-v1",
        "parser_version": PARSER_VERSION,
        "family": family,
        "artifact_scope": artifact_scope,
        "commercial_grade_ready": False,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "status": "triage-depth-improved-report-grade-blocked",
        "depth_score": round(decoded_count / total_components, 3) if total_components else 0.0,
        "decoded_component_count": decoded_count,
        "total_component_count": total_components,
        "decoded_components": decoded_components,
        "validation_summary": {
            "passed_ids": [
                str(item.get("id"))
                for item in validation_matrix
                if isinstance(item, Mapping) and item.get("passed")
            ],
            "failed_ids": [
                str(item.get("id"))
                for item in validation_matrix
                if isinstance(item, Mapping) and not item.get("passed")
            ],
            "transaction_log_status": str(transaction_log_evidence.get("status") or "unknown"),
            "transaction_log_replay_applied": bool(transaction_log_evidence.get("transaction_log_replay_applied")),
            "transaction_replay_validation_status": str(
                replay_validation_profile.get("validation_status") or ""
            ),
            "transaction_replay_validation_hash": str(
                transaction_log_evidence.get("replay_validation_profile_hash") or ""
            ),
            "recovery_validation_status": str(recovery_profile.get("independent_validation_status") or ""),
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
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": (
                details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
            ).get("sha256", ""),
            "hive_name": str(details.get("hive_name") or ""),
            "hive_hint": str(details.get("hive_hint") or ""),
            "cell_offset": details.get("cell_offset", ""),
            "key_path": str(details.get("key_path") or details.get("key_path_candidate") or ""),
            "value_name": str(details.get("name") or ""),
        },
        "registry_subkey_list_profile": dict(details.get("registry_subkey_list_profile") or {})
        if isinstance(details.get("registry_subkey_list_profile"), Mapping)
        else {},
        "registry_value_list_profile": dict(details.get("registry_value_list_profile") or {})
        if isinstance(details.get("registry_value_list_profile"), Mapping)
        else {},
        "registry_key_tree_reconstruction_profile": dict(details.get("registry_key_tree_reconstruction_profile") or {})
        if isinstance(details.get("registry_key_tree_reconstruction_profile"), Mapping)
        else {},
        "blockers": blockers,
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
    family: str,
    details: Mapping[str, object],
    transaction_log_evidence: Mapping[str, object],
    recovery_profile: Mapping[str, object],
) -> dict[str, bool]:
    if family == "key-tree":
        subkey_profile = (
            details.get("registry_subkey_list_profile")
            if isinstance(details.get("registry_subkey_list_profile"), Mapping)
            else {}
        )
        value_profile = (
            details.get("registry_value_list_profile")
            if isinstance(details.get("registry_value_list_profile"), Mapping)
            else {}
        )
        return {
            "regf_header": bool(details.get("registry_native_capabilities", {}).get("regf_header", False))
            if isinstance(details.get("registry_native_capabilities"), Mapping)
            else True,
            "hbin_cell_walk": True,
            "nk_key_cell_decode": bool(details.get("name") or details.get("key_path")),
            "parent_chain_path_reconstruction": bool(details.get("key_path_confidence") == "parent-chain"),
            "subkey_list_linking": subkey_profile.get("list_validation_status") == "resolved"
            or bool(details.get("subkey_cell_offsets") is not None),
            "value_list_linking": str(value_profile.get("status") or "") in {"not-declared", "resolved"}
            or bool(details.get("value_cell_offsets") is not None),
            "transaction_log_context_recorded": bool(transaction_log_evidence.get("status")),
            "transaction_log_replay": bool(transaction_log_evidence.get("transaction_log_replay_applied")),
            "trusted_key_tree_diff": False,
        }
    return {
        "regf_header": True,
        "hbin_cell_walk": True,
        "deleted_free_cell_candidate_labeling": bool(details.get("allocation_status") == "free-or-deleted-candidate"),
        "cell_signature_confirmed": str(details.get("candidate_kind") or "").startswith("deleted-or-free")
        or bool((details.get("registry_recovery_evidence") or {}).get("cell_signature"))
        if isinstance(details.get("registry_recovery_evidence"), Mapping)
        else bool(details.get("candidate_kind")),
        "parent_or_path_context": bool(details.get("parent_key_path_candidate") or details.get("key_path_candidate")),
        "inline_value_preview": bool(details.get("decoded_data_preview")),
        "recovery_reportability_decision": bool(recovery_profile.get("reportability_decision")),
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
    missing_subkey_offsets: Sequence[int],
    missing_value_offsets: Sequence[int],
    hive_valid: bool,
    relationship_profile: Mapping[str, object] | None = None,
    transaction_log_evidence: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    relationship_profile = relationship_profile or {}
    transaction_log_evidence = transaction_log_evidence or {}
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
            "passed": path_confidence in {"parent-chain", "root-cell"},
            "severity": "high",
            "detail": path_confidence,
        },
        {
            "id": "root-reachability",
            "label": "Root-cell reachability",
            "passed": bool(relationship_profile.get("root_reachable")),
            "severity": "high",
            "detail": f"root={relationship_profile.get('root_cell_offset', 0)} cell={relationship_profile.get('cell_offset', 0)}",
        },
        {
            "id": "child-parent-backlinks",
            "label": "Child parent backlinks",
            "passed": not bool(relationship_profile.get("missing_child_backlink_cell_offsets")),
            "severity": "medium",
            "detail": f"missing={len(relationship_profile.get('missing_child_backlink_cell_offsets', []) or [])}",
        },
        {
            "id": "subkey-list-resolution",
            "label": "Subkey list resolution",
            "passed": not missing_subkey_offsets,
            "severity": "medium",
            "detail": f"missing={len(missing_subkey_offsets)}",
        },
        {
            "id": "value-list-resolution",
            "label": "Value list resolution",
            "passed": not missing_value_offsets,
            "severity": "medium",
            "detail": f"missing={len(missing_value_offsets)}",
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
            "passed": bool(transaction_log_evidence.get("status")),
            "severity": "medium",
            "detail": str(transaction_log_evidence.get("status") or "unknown"),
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
    validation_required: bool,
    recovery_candidate: bool,
    extra_blockers: Sequence[str],
    gap_ids: Sequence[str],
) -> dict[str, object]:
    failed = [str(item.get("id")) for item in validation_matrix if isinstance(item, Mapping) and not item.get("passed")]
    blockers = list(REGISTRY_REPORT_GRADE_BLOCKERS)
    blockers.extend(f"validation-check-failed:{item}" for item in failed)
    blockers.extend(str(item) for item in extra_blockers if str(item))
    if validation_required:
        blockers.append("registry-native-validation-required")
    if recovery_candidate:
        blockers.append("deleted-or-free-cell-independent-validation-required")
    blockers = sorted(set(blockers))
    if not failed and not recovery_candidate:
        status = "triage-validated-report-grade-blocked"
    elif recovery_candidate:
        status = "recovery-candidate-validation-required"
    else:
        status = "validation-required"
    return {
        "report_grade_ready": False,
        "status": status,
        "blockers": blockers,
        "validated_strengths": [
            str(item.get("id"))
            for item in validation_matrix
            if isinstance(item, Mapping) and item.get("passed")
        ],
        "commercial_gap_ids": list(gap_ids),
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
