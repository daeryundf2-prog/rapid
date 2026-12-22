"""Assembles, assesses and writes a validation package."""

from __future__ import annotations

import platform
from collections.abc import Mapping
from pathlib import Path

from ..commercial_readiness import build_commercial_readiness_report
from ..docs import write_result
from ..enterprise import build_enterprise_policy
from ..forensic_accuracy import (
    build_accuracy_gate,
    build_core_forensics_accuracy_profiles,
    build_core_forensics_known_answer_template,
)
from ..trusted_diff import missing_trusted_diff
from ..validation_diff_runners import build_validation_diff_runner_matrix
from ..validation_final_qc import build_final_qc_execution_report
from .constants import (
    DEPLOYMENT_OPERATIONS_GAP_IDS,
    VALIDATION_ARTIFACTS_NAME,
    VALIDATION_JSON_NAME,
    VALIDATION_MARKDOWN_NAME,
    VALIDATION_PACKAGE_GAP_ID,
    VALIDATION_PACKAGE_REQUIRED_OUTPUTS,
    VALIDATION_PACKAGE_TRUSTED_DIFF_BLOCKER_85,
    ValidationError,
    now_iso,
)
from .external_tools import (
    build_external_tool_version_assessment,
    build_external_tool_versions,
)
from .independent import (
    build_independent_validation_plan,
    build_independent_validation_report,
)
from .known_answer import build_known_answer_validation
from .legal_defensibility import build_validation_legal_defensibility_matrix
from .manifest_diff import trusted_diff_passed
from .markdown import render_validation_markdown
from .operations import (
    build_commercial_gap_assessment,
    build_deployment_operations_assessment,
    build_known_limits,
    build_recommended_commands,
    build_release_artifact_requirements,
    build_required_documents,
    build_support_sla_template,
)
from .package_manifest import (
    build_validation_artifact_manifest,
    build_validation_package_manifest_profile,
    build_validation_package_report_grade_validation_plan,
)
from .parser_fixtures import build_parser_fixture_corpus
from .parser_risk import (
    build_parser_false_positive_false_negative_notes,
    build_parser_fp_fn_risk_register_manifest,
    build_parser_fp_fn_risk_register_profile,
)


def build_validation_package(
    *,
    output_dir: Path,
    overwrite: bool = False,
    known_answer_manifest: Path | None = None,
    fixture_root: Path | None = None,
    independent_report: Path | None = None,
) -> dict[str, object]:
    output_dir = output_dir.expanduser().resolve()
    if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
        raise ValidationError(f"validation output directory is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / VALIDATION_JSON_NAME
    markdown_path = output_dir / VALIDATION_MARKDOWN_NAME
    artifacts_path = output_dir / VALIDATION_ARTIFACTS_NAME
    fixture_root = (fixture_root or Path.cwd()).expanduser().resolve()
    commercial_readiness_gate = build_commercial_readiness_report()
    known_answer_validation = build_known_answer_validation(known_answer_manifest)
    parser_fixture_corpus = build_parser_fixture_corpus(fixture_root)
    parser_fp_fn_notes = build_parser_false_positive_false_negative_notes()
    parser_fp_fn_manifest = build_parser_fp_fn_risk_register_manifest(parser_fp_fn_notes)
    parser_fp_fn_profile = build_parser_fp_fn_risk_register_profile(
        parser_fp_fn_notes,
        manifest=parser_fp_fn_manifest,
    )
    core_forensics_accuracy_profiles = build_core_forensics_accuracy_profiles()
    core_forensics_known_answer_template = build_core_forensics_known_answer_template()
    validation_diff_runner_matrix = build_validation_diff_runner_matrix()
    final_qc_execution_report = build_final_qc_execution_report()
    independent_validation_report = build_independent_validation_report(independent_report)
    validation_package_assessment = build_validation_package_assessment(output_dir)

    def legal_defensibility_matrix(package_assessment: Mapping[str, object]) -> dict[str, object]:
        return build_validation_legal_defensibility_matrix(
            known_answer_validation=known_answer_validation,
            parser_fixture_corpus=parser_fixture_corpus,
            parser_fp_fn_profile=parser_fp_fn_profile,
            independent_validation_report=independent_validation_report,
            validation_package_assessment=package_assessment,
            final_qc_execution_report=final_qc_execution_report,
            core_forensics_accuracy_profiles=core_forensics_accuracy_profiles,
        )

    def write_outputs() -> None:
        write_result(payload, json_path)
        markdown_path.write_text(render_validation_markdown(payload), encoding="utf-8")
        write_result(build_validation_artifact_manifest(output_dir, (json_path, markdown_path)), artifacts_path)

    payload: dict[str, object] = {
        "command": "validation",
        "generated_at": now_iso(),
        "platform": platform.platform(),
        "score_target": 100,
        "internal_roadmap_score": 100,
        "commercial_readiness_score": commercial_readiness_gate["readiness_score"],
        "status": "outputs-not-written",
        "output_dir": str(output_dir),
        "outputs": {
            "json": str(json_path),
            "markdown": str(markdown_path),
            "artifact_manifest": str(artifacts_path),
        },
        "checks": build_validation_checks(),
        "validation_package_assessment": validation_package_assessment,
        "known_answer_validation": known_answer_validation,
        "core_forensics_accuracy_profiles": core_forensics_accuracy_profiles,
        "core_forensics_known_answer_template": core_forensics_known_answer_template,
        "parser_fixture_corpus": parser_fixture_corpus,
        "parser_false_positive_false_negative_notes": parser_fp_fn_notes,
        "parser_fp_fn_risk_register_profile": parser_fp_fn_profile,
        "parser_fp_fn_risk_register_manifest": parser_fp_fn_manifest,
        "validation_diff_runner_matrix": validation_diff_runner_matrix,
        "final_qc_execution_report": final_qc_execution_report,
        "independent_validation_report": independent_validation_report,
        "validation_legal_defensibility_matrix": legal_defensibility_matrix(validation_package_assessment),
        "external_tool_versions": build_external_tool_versions(),
        "external_tool_version_assessment": build_external_tool_version_assessment(),
        "enterprise_policy": build_enterprise_policy(),
        "deployment_operations_gap_ids": DEPLOYMENT_OPERATIONS_GAP_IDS,
        "deployment_operations_assessment": build_deployment_operations_assessment(),
        "commercial_readiness_gate": commercial_readiness_gate,
        "commercial_gap_assessment": build_commercial_gap_assessment(),
        "release_artifact_requirements": build_release_artifact_requirements(),
        "independent_validation_plan": build_independent_validation_plan(),
        "support_sla_template": build_support_sla_template(),
        "recommended_commands": build_recommended_commands(),
        "required_documents": build_required_documents(),
        "known_limits": build_known_limits(),
        "release_decision": {
            "meaning": "Internal 100-point target is met when these checks are run and attached to a release.",
            "external_requirements": [
                "Independent legal validation remains an organization process, not a CLI guarantee.",
                "Signed Windows/macOS installers require release infrastructure outside the source tree.",
                "Commercial support SLAs and training material must be maintained by the operator/vendor.",
            ],
        },
    }
    write_outputs()
    final_output_presence = {
        name: (output_dir / name).is_file() for name in VALIDATION_PACKAGE_REQUIRED_OUTPUTS
    }
    validation_package_assessment = build_validation_package_assessment(
        output_dir,
        required_output_presence=final_output_presence,
    )
    payload["validation_package_assessment"] = validation_package_assessment
    payload["validation_legal_defensibility_matrix"] = legal_defensibility_matrix(validation_package_assessment)
    payload["status"] = _package_status(final_output_presence, str(known_answer_validation["status"]))
    write_outputs()
    return payload


def _package_status(output_presence: Mapping[str, bool], known_answer_status: str) -> str:
    """``release-validation-package-ready`` only with every output and without a failed or open known answer.

    The release scripts gate on this value (``scripts/verify-release-evidence.py``). A package
    without a known-answer manifest is still ready; its ``known_answer_validation`` says so.
    """
    if not all(output_presence.values()):
        return "outputs-missing"
    if known_answer_status not in {"not-provided", "all-passed"}:
        return "known-answer-results-open"
    return "release-validation-package-ready"


def build_validation_package_assessment(
    output_dir: Path,
    *,
    required_output_presence: Mapping[str, bool] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    satisfied = [
        "validation JSON output generated",
        "validation Markdown output generated",
        "artifact hash manifest generated",
        "validation package manifest profile emitted",
        "package manifest hash emitted",
        "reproduction commands recorded",
        "known-answer/fixture sections included",
        "package generation limitation warning",
    ]
    package_manifest = build_validation_package_manifest_profile(
        output_dir,
        [],
        required_output_presence=required_output_presence,
    )
    report_grade_validation_plan = build_validation_package_report_grade_validation_plan(
        package_manifest=package_manifest,
        trusted_diff=trusted_diff,
    )
    if trusted_diff_passed(trusted_diff):
        satisfied.append("trusted validation package manifest diff pass")
    satisfied.extend(
        [
            "validation package report-grade validation plan emitted",
            "validation package report-grade ready slots emitted",
        ]
    )
    blockers = [
        "package-generation-does-not-prove-tests-were-run-unless-evidence-is-attached",
        "independent-lab-validation-remains-operator-owned",
        "court-admissibility-depends-on-jurisdiction-lab-policy-and-expert-testimony",
    ]
    if not trusted_diff_passed(trusted_diff):
        blockers.append(VALIDATION_PACKAGE_TRUSTED_DIFF_BLOCKER_85)
    blockers = list(dict.fromkeys([*blockers, *report_grade_validation_plan["blockers"]]))
    return {
        "component": "tool-validation-package",
        "status": "json-markdown-hash-manifest-generated",
        "commercial_gap_ids": [VALIDATION_PACKAGE_GAP_ID],
        "output_dir": str(output_dir),
        "outputs": [VALIDATION_JSON_NAME, VALIDATION_MARKDOWN_NAME, VALIDATION_ARTIFACTS_NAME],
        "validation_package_manifest": package_manifest,
        "package_manifest_hash": package_manifest["package_manifest_hash"],
        "validation_package_report_grade_validation_plan": report_grade_validation_plan,
        "validation_package_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "trusted_validation_package_diff": dict(trusted_diff) if trusted_diff else missing_trusted_diff(
            VALIDATION_PACKAGE_GAP_ID,
            VALIDATION_PACKAGE_TRUSTED_DIFF_BLOCKER_85,
            trusted_tool="validation-package-manifest",
        ),
        "core_accuracy_gates": [
            build_accuracy_gate(
                85,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"output_dir:{output_dir}",
                    VALIDATION_JSON_NAME,
                    VALIDATION_MARKDOWN_NAME,
                    VALIDATION_ARTIFACTS_NAME,
                    f"package_manifest_hash:{package_manifest['package_manifest_hash']}",
                    f"validation_package_report_grade_validation_plan_hash:{report_grade_validation_plan['validation_plan_hash']}",
                    f"report_grade_ready_slot_count:{report_grade_validation_plan['ready_slot_count']}",
                    f"report_grade_blocking_slot_count:{report_grade_validation_plan['blocking_slot_count']}",
                ],
            )
        ],
        "supports": [
            "known-answer-manifest-ingest",
            "parser-fixture-corpus-inventory",
            "parser-false-positive-false-negative-notes",
            "independent-report-hash-attachment",
            "validation-output-hash-manifest",
        ],
        "blockers": blockers,
    }


def build_validation_checks() -> list[dict[str, object]]:
    return [
        {
            "id": "unit-tests",
            "category": "quality",
            "status": "required",
            "evidence": "Full Python unittest output for the release commit.",
            "required_for_release": True,
        },
        {
            "id": "build-artifacts",
            "category": "packaging",
            "status": "required",
            "evidence": "Wheel/sdist build output and portable ZIP smoke result.",
            "required_for_release": True,
        },
        {
            "id": "windows-code-signing",
            "category": "packaging",
            "status": "operator-owned",
            "evidence": "Authenticode signature verification output for Windows executable/installers, including certificate subject, timestamp, and SHA256.",
            "required_for_release": False,
        },
        {
            "id": "macos-notarization",
            "category": "packaging",
            "status": "operator-owned",
            "evidence": "macOS codesign verification, notarization ticket/staple output, Gatekeeper assessment, and package SHA256.",
            "required_for_release": False,
        },
        {
            "id": "release-checksums-sbom",
            "category": "supply-chain",
            "status": "required",
            "evidence": "Release artifact SHA256SUMS, dependency lock/build metadata, and SBOM or dependency inventory.",
            "required_for_release": True,
        },
        {
            "id": "fresh-machine-smoke",
            "category": "usability",
            "status": "required",
            "evidence": "Windows and macOS checklist run from docs/rapidtriage-fresh-machine-smoke-test.md.",
            "required_for_release": True,
        },
        {
            "id": "sample-case",
            "category": "workflow",
            "status": "required",
            "evidence": "rapidtriage sample --run output with run summary, report, and searchable results.",
            "required_for_release": True,
        },
        {
            "id": "benchmark",
            "category": "performance",
            "status": "required",
            "evidence": "rapidtriage benchmark JSON/Markdown attached to release notes.",
            "required_for_release": True,
        },
        {
            "id": "parser-coverage",
            "category": "forensic-coverage",
            "status": "required",
            "evidence": "docs/rapidtriage-parser-coverage.md and deterministic parser fixture tests.",
            "required_for_release": True,
        },
        {
            "id": "known-limitations",
            "category": "trust",
            "status": "required",
            "evidence": "docs/rapidtriage-known-limitations.md reviewed for the release version.",
            "required_for_release": True,
        },
        {
            "id": "chain-of-custody",
            "category": "evidence",
            "status": "required",
            "evidence": "Submission bundle hash manifest, audit events, source paths, and review decisions.",
            "required_for_release": True,
        },
        {
            "id": "security-posture",
            "category": "security",
            "status": "required",
            "evidence": "Localhost default, remote auth-token requirement, path handling tests, and release notes warning.",
            "required_for_release": True,
        },
        {
            "id": "support-readiness",
            "category": "operations",
            "status": "operator-owned",
            "evidence": "Support contact, triage SLA, training material, escalation process, and emergency parser-fix policy for deployed users.",
            "required_for_release": False,
        },
    ]
