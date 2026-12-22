"""Per-item legal defensibility matrix of a validation package."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..independent_reference import not_validated
from .constants import VALIDATION_LEGAL_DEFENSIBILITY_ITEM_NUMBERS, hashlib_json

# WHY: item number, component, evidence input, blockers and the final-QC contract item (0 when no contract covers the control).
LEGAL_DEFENSIBILITY_CONTROLS = (
    (
        86,
        "chain-of-custody workflow",
        "chain_of_custody",
        ["signed-custody-handoff-required", "trusted-custody-event-manifest-diff-missing"],
        86,
    ),
    (
        87,
        "evidence acquisition hash workflow",
        "chain_of_custody",
        ["whole-device-acquisition-hash-required", "trusted-acquisition-hash-manifest-diff-missing"],
        0,
    ),
    (
        88,
        "immutable analyst audit log",
        "audit_bundle",
        ["signed-audit-export-bundle-required", "trusted-audit-hash-chain-diff-missing"],
        87,
    ),
    (
        89,
        "report reproducibility",
        "exhibit_bundle",
        ["repeat-run-report-replay-evidence-required", "trusted-report-replay-manifest-diff-missing"],
        0,
    ),
    (
        90,
        "report source provenance completeness",
        "exhibit_bundle",
        ["source-viewer-roundtrip-evidence-required", "trusted-provenance-manifest-diff-missing"],
        0,
    ),
    (
        97,
        "timezone normalization validation",
        "",
        ["timezone-known-answer-dst-corpus-required", "trusted-timezone-normalization-matrix-diff-missing"],
        0,
    ),
    (
        98,
        "clock skew analysis",
        "",
        ["clock-baseline-corpus-required", "trusted-clock-skew-baseline-diff-missing"],
        0,
    ),
)


def build_validation_legal_defensibility_matrix(
    *,
    known_answer_validation: Mapping[str, object],
    parser_fixture_corpus: Mapping[str, object],
    parser_fp_fn_profile: Mapping[str, object],
    independent_validation_report: Mapping[str, object],
    validation_package_assessment: Mapping[str, object],
    final_qc_execution_report: Mapping[str, object] | None = None,
    core_forensics_accuracy_profiles: Mapping[str, object] | None = None,
) -> dict[str, object]:
    coverage_by_item = known_answer_coverage_by_item(known_answer_validation)
    accuracy_profiles = accuracy_profiles_by_item(core_forensics_accuracy_profiles or {})
    final_qc = final_qc_execution_report or {}
    final_qc_contracts = final_qc_contracts_by_item(final_qc)
    source_rows = validation_evidence_rows(
        known_answer_validation=known_answer_validation,
        parser_fixture_corpus=parser_fixture_corpus,
        parser_fp_fn_profile=parser_fp_fn_profile,
        independent_validation_report=independent_validation_report,
        validation_package_assessment=validation_package_assessment,
        coverage_by_item=coverage_by_item,
    )
    source_rows.extend(
        build_legal_defensibility_control_row(
            item_number=number,
            component=component,
            contract=final_qc_contracts.get(contract_item_number, {}) if contract_item_number else {},
            accuracy_profile=accuracy_profiles.get(number, {}),
            known_answer_coverage=coverage_by_item.get(number, {}),
            final_qc_execution_report=final_qc,
            evidence_input_key=evidence_input_key,
            fallback_blockers=fallback_blockers,
        )
        for number, component, evidence_input_key, fallback_blockers, contract_item_number in LEGAL_DEFENSIBILITY_CONTROLS
    )
    rows = [{**row, "row_hash": hashlib_json(row)} for row in source_rows]
    matrix_core = {
        "profile_version": "validation-legal-defensibility-matrix-v1",
        "item_numbers": VALIDATION_LEGAL_DEFENSIBILITY_ITEM_NUMBERS,
        "row_count": len(rows),
        "implemented_count": sum(1 for row in rows if row["implemented"]),
        "usable_count": sum(1 for row in rows if row["usable"]),
        "validated_count": sum(1 for row in rows if row["validated"]),
        "external_evidence_required_count": sum(1 for row in rows if row["external_evidence_required"]),
        "commercial_grade_count": sum(1 for row in rows if row["commercial_grade_ready"]),
        "rows": rows,
        "commercial_claim_allowed": all(bool(row["commercial_grade_ready"]) for row in rows),
        "operator_warning": (
            "Rows are marked validated only with an independent reference tool, its version and file hash. Commercial-grade legal claims still require "
            "trusted diffs, independent review, signed custody/audit/exhibit records, and jurisdiction-specific signoff."
        ),
    }
    return {**matrix_core, "matrix_hash": hashlib_json(matrix_core)}


def validation_evidence_rows(
    *,
    known_answer_validation: Mapping[str, object],
    parser_fixture_corpus: Mapping[str, object],
    parser_fp_fn_profile: Mapping[str, object],
    independent_validation_report: Mapping[str, object],
    validation_package_assessment: Mapping[str, object],
    coverage_by_item: Mapping[int, Mapping[str, object]],
) -> list[dict[str, object]]:
    """Rows of the validation sections themselves, items 81 to 85."""
    return [
        {
            "item_number": 81,
            "gap_id": "#81",
            "component": "known-answer validation",
            "status": str(known_answer_validation.get("status") or ""),
            "primary_hash": str(known_answer_validation.get("known_answer_pipeline_manifest_hash") or ""),
            "secondary_hash": str(known_answer_validation.get("dataset_evidence_matrix_hash") or ""),
            "blockers": list(known_answer_validation.get("blockers") or []),
            "implemented": True,
            "usable": True,
            **validated_fields(coverage_by_item.get(81, {})),
            "external_evidence_required": True,
            "evidence_scope": "known-answer-manifest",
            "known_answer_coverage": coverage_by_item.get(81, {}),
            "commercial_grade_ready": bool(known_answer_validation.get("ready_for_court_report"))
            and not bool(known_answer_validation.get("blockers")),
        },
        {
            "item_number": 82,
            "gap_id": "#82",
            "component": "parser fixture corpus",
            "status": str(parser_fixture_corpus.get("coverage_status") or ""),
            "primary_hash": str(parser_fixture_corpus.get("fixture_corpus_digest") or ""),
            "secondary_hash": str(parser_fixture_corpus.get("fixture_release_gate_matrix_hash") or ""),
            "blockers": list(parser_fixture_corpus.get("blockers") or []),
            "implemented": True,
            "usable": True,
            **validated_fields(coverage_by_item.get(82, {})),
            "external_evidence_required": True,
            "evidence_scope": "fixture-corpus",
            "known_answer_coverage": coverage_by_item.get(82, {}),
            "commercial_grade_ready": bool(parser_fixture_corpus.get("ready_for_court_report"))
            and not bool(parser_fixture_corpus.get("blockers")),
        },
        {
            "item_number": 83,
            "gap_id": "#83",
            "component": "parser FP/FN risk register",
            "status": str(parser_fp_fn_profile.get("status") or "partial"),
            "primary_hash": str(parser_fp_fn_profile.get("risk_register_manifest_hash") or ""),
            "secondary_hash": str(parser_fp_fn_profile.get("risk_matrix_hash") or ""),
            "blockers": list(parser_fp_fn_profile.get("required_before_report") or []),
            "implemented": True,
            "usable": True,
            **validated_fields(coverage_by_item.get(83, {})),
            "external_evidence_required": True,
            "evidence_scope": "fp-fn-risk-register",
            "known_answer_coverage": coverage_by_item.get(83, {}),
            "commercial_grade_ready": bool(parser_fp_fn_profile.get("commercial_claim_allowed")),
        },
        {
            "item_number": 84,
            "gap_id": "#84",
            "component": "independent validation report",
            "status": str(independent_validation_report.get("status") or ""),
            "primary_hash": str(independent_validation_report.get("independent_validation_package_manifest_hash") or ""),
            "secondary_hash": str(
                (independent_validation_report.get("independent_validation_manifest") or {}).get("signoff_status_hash")
                if isinstance(independent_validation_report.get("independent_validation_manifest"), Mapping)
                else ""
            ),
            "blockers": list(independent_validation_report.get("blockers") or []),
            "implemented": True,
            "usable": True,
            **validated_fields(coverage_by_item.get(84, {})),
            "external_evidence_required": True,
            "evidence_scope": "independent-validation-report",
            "known_answer_coverage": coverage_by_item.get(84, {}),
            "commercial_grade_ready": bool(independent_validation_report.get("ready_for_court_report")),
        },
        {
            "item_number": 85,
            "gap_id": "#85",
            "component": "validation package automation",
            "status": str(validation_package_assessment.get("status") or ""),
            "primary_hash": str(validation_package_assessment.get("package_manifest_hash") or ""),
            "secondary_hash": str(
                (validation_package_assessment.get("validation_package_manifest") or {}).get("artifact_set_hash")
                if isinstance(validation_package_assessment.get("validation_package_manifest"), Mapping)
                else ""
            ),
            "blockers": list(validation_package_assessment.get("blockers") or []),
            "implemented": True,
            "usable": True,
            **validated_fields(coverage_by_item.get(85, {})),
            "external_evidence_required": True,
            "evidence_scope": "validation-package-artifacts",
            "known_answer_coverage": coverage_by_item.get(85, {}),
            "commercial_grade_ready": bool(validation_package_assessment.get("ready_for_court_report")),
        },
    ]


def known_answer_coverage_by_item(known_answer_validation: Mapping[str, object]) -> dict[int, dict[str, object]]:
    pipeline = known_answer_validation.get("known_answer_pipeline_manifest")
    if not isinstance(pipeline, Mapping):
        return {}
    coverage_rows = pipeline.get("coverage_by_item")
    if not isinstance(coverage_rows, list):
        return {}
    coverage: dict[int, dict[str, object]] = {}
    for row in coverage_rows:
        if not isinstance(row, Mapping):
            continue
        try:
            item_number = int(row.get("item_number") or 0)
        except (TypeError, ValueError):
            continue
        if item_number:
            coverage[item_number] = dict(row)
    return coverage


def accuracy_profiles_by_item(core_forensics_accuracy_profiles: Mapping[str, object]) -> dict[int, dict[str, object]]:
    rows = core_forensics_accuracy_profiles.get("profiles")
    if not isinstance(rows, list):
        return {}
    profiles: dict[int, dict[str, object]] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        try:
            item_number = int(row.get("number") or 0)
        except (TypeError, ValueError):
            continue
        if item_number:
            profiles[item_number] = dict(row)
    return profiles


def final_qc_contracts_by_item(final_qc_execution_report: Mapping[str, object]) -> dict[int, dict[str, object]]:
    contract = final_qc_execution_report.get("legal_submission_qc_contract")
    if not isinstance(contract, Mapping):
        return {}
    rows = contract.get("contracts")
    if not isinstance(rows, list):
        return {}
    contracts: dict[int, dict[str, object]] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        try:
            item_number = int(row.get("qc_prep_item_number") or 0)
        except (TypeError, ValueError):
            continue
        if item_number:
            contracts[item_number] = dict(row)
    return contracts


def build_legal_defensibility_control_row(
    *,
    item_number: int,
    component: str,
    contract: Mapping[str, object],
    accuracy_profile: Mapping[str, object],
    known_answer_coverage: Mapping[str, object],
    final_qc_execution_report: Mapping[str, object],
    evidence_input_key: str,
    fallback_blockers: Sequence[str],
) -> dict[str, object]:
    evidence_state = final_qc_evidence_state(final_qc_execution_report, evidence_input_key)
    coverage_passed = known_answer_coverage_passed(known_answer_coverage)
    validated = validated_fields(known_answer_coverage)
    contract_attached = bool(contract.get("attached"))
    evidence_attached = bool(evidence_state.get("exists"))
    profile_hash = hashlib_json(
        {
            "profile": {
                "item_number": item_number,
                "title": str(accuracy_profile.get("title") or component),
                "required_checks": list(accuracy_profile.get("required_checks") or []),
                "minimum_evidence": list(accuracy_profile.get("minimum_evidence") or []),
                "oracle": str(accuracy_profile.get("oracle") or ""),
            }
        }
    )
    blockers = list(fallback_blockers)
    if not coverage_passed:
        blockers.append(f"internal-known-answer-#{item_number}-coverage-required")
    if evidence_input_key and not evidence_attached:
        blockers.append(f"{evidence_input_key.replace('_', '-')}-attachment-required")
    if not contract:
        blockers.append("final-qc-contract-required")
    if evidence_attached or contract_attached:
        status = "attached-evidence-present" if evidence_attached else "contract-ready"
    elif validated["validated"]:
        status = "validated-independent-reference"
    else:
        status = "internal-fixture-only" if coverage_passed else "external-evidence-required"
    return {
        "item_number": item_number,
        "gap_id": f"#{item_number}",
        "component": component,
        "status": status,
        "primary_hash": str(evidence_state.get("sha256") or profile_hash),
        "secondary_hash": str(contract.get("profile_version") or ""),
        "blockers": blockers,
        "implemented": bool(accuracy_profile) or bool(contract),
        "usable": bool(accuracy_profile) or bool(contract),
        **validated,
        "external_evidence_required": True,
        "evidence_scope": "case-report-control-and-known-answer-coverage",
        "known_answer_coverage": dict(known_answer_coverage),
        "accuracy_profile_hash": profile_hash,
        "commercial_grade_ready": False,
    }


def validated_fields(known_answer_coverage: Mapping[str, object]) -> dict[str, object]:
    """Validated only when every passing dataset of the item was compared with an independent reference."""
    independent = int(known_answer_coverage.get("independent_reference_count") or 0)
    if known_answer_coverage_passed(known_answer_coverage) and independent == known_answer_coverage.get("dataset_count"):
        return {"validated": True, "validated_missing": []}
    return not_validated()


def known_answer_coverage_passed(known_answer_coverage: Mapping[str, object]) -> bool:
    if not known_answer_coverage:
        return False
    dataset_count = int(known_answer_coverage.get("dataset_count") or 0)
    pass_count = int(known_answer_coverage.get("pass_count") or 0)
    expected_assertion_count = int(known_answer_coverage.get("expected_assertion_count") or 0)
    evidence_hash_count = int(known_answer_coverage.get("evidence_hash_count") or 0)
    return dataset_count > 0 and pass_count == dataset_count and expected_assertion_count > 0 and evidence_hash_count > 0


def final_qc_evidence_state(
    final_qc_execution_report: Mapping[str, object],
    evidence_input_key: str,
) -> dict[str, object]:
    if not evidence_input_key:
        return {"path": "", "exists": False, "sha256": "", "bytes": 0}
    inputs = final_qc_execution_report.get("evidence_inputs")
    if not isinstance(inputs, Mapping):
        return {"path": "", "exists": False, "sha256": "", "bytes": 0}
    state = inputs.get(evidence_input_key)
    return dict(state) if isinstance(state, Mapping) else {"path": "", "exists": False, "sha256": "", "bytes": 0}
