"""Trusted diffs, accuracy gates and functional profiles of the operations documents."""

from __future__ import annotations

from rapidtriage.core.forensic_accuracy import build_accuracy_gate

from .constants import (
    ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
    ANALYST_QUICKSTART_LAB_GAP_ID,
    FUNCTIONAL_OPERATIONS_BATCH_ID,
    LTS_HOTFIX_POLICY_GAP_ID,
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS,
    OPERATIONS_DOCUMENT_TRUSTED_TOOLS,
    RELEASE_NOTES_CHANGELOG_GAP_ID,
    SUPPORT_SLA_GAP_ID,
    TRAINING_CURRICULUM_GAP_ID,
)
from .packaging_gates import normalize_release_packaging_value


def missing_operations_document_trusted_diff(number: int) -> dict[str, object]:
    trusted_tools = {
        112: "release-notes-ci-gate",
        113: "lts-hotfix-policy-review",
        114: "support-desk-sla-attestation",
        115: "training-delivery-log",
        116: "quickstart-lab-run-log",
        117: "admin-deployment-proof",
    }
    gap_ids = {
        112: RELEASE_NOTES_CHANGELOG_GAP_ID,
        113: LTS_HOTFIX_POLICY_GAP_ID,
        114: SUPPORT_SLA_GAP_ID,
        115: TRAINING_CURRICULUM_GAP_ID,
        116: ANALYST_QUICKSTART_LAB_GAP_ID,
        117: ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
    }
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [gap_ids[number]],
        "blocker": OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[number],
        "required_trusted_tool": trusted_tools[number],
    }


def build_operations_document_trusted_diff(
    number: int,
    rapid_payload: dict[str, object],
    trusted_payload: dict[str, object],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    gap_ids = {
        112: RELEASE_NOTES_CHANGELOG_GAP_ID,
        113: LTS_HOTFIX_POLICY_GAP_ID,
        114: SUPPORT_SLA_GAP_ID,
        115: TRAINING_CURRICULUM_GAP_ID,
        116: ANALYST_QUICKSTART_LAB_GAP_ID,
        117: ADMIN_DEPLOYMENT_GUIDE_GAP_ID,
    }
    compared_fields = [
        "status",
        "documents",
        "commercial_gap_ids",
        "document_evidence_manifest_hashes",
        "document_evidence_matrix_hashes",
        "document_report_grade_validation_plan_hashes",
        "document_evidence_slots",
    ]
    mismatches = []
    for field in compared_fields:
        rapid_value = normalize_release_packaging_value(rapid_payload.get(field))
        trusted_value = normalize_release_packaging_value(trusted_payload.get(field))
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    status = "pass" if not mismatches and trusted_tool in OPERATIONS_DOCUMENT_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [gap_ids[number]],
        "compared_fields": compared_fields,
        "mismatches": mismatches,
        "blocker": None if status == "pass" else OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[number],
    }


def operations_documents_core_accuracy_gates(
    trusted_diffs: dict[int, dict[str, object]] | None = None,
    evidence_manifests: dict[str, dict[str, object]] | None = None,
    report_grade_validation_plans: dict[str, dict[str, object]] | None = None,
) -> list[dict[str, object]]:
    checks_by_item = {
        112: ["release notes template packaged", "known limits section required", "validation state section required", "migration notes section required", "CI changelog blocker disclosed"],
        113: ["LTS policy document packaged", "hotfix criteria documented", "backport validation documented", "emergency patch gate documented", "operator maintenance blocker disclosed"],
        114: ["support SLA document packaged", "severity levels emitted", "response targets emitted", "secure intake requirement emitted", "staffed support blocker disclosed"],
        115: ["training curriculum packaged", "analyst curriculum documented", "admin curriculum documented", "validation exercise documented", "training delivery blocker disclosed"],
        116: ["quickstart lab documented", "sample workflow command recorded", "ingest/search/review/report steps documented", "bundle verification documented", "real training run blocker disclosed"],
        117: ["admin guide packaged", "install/update guidance documented", "auth/network guidance documented", "backup/restore guidance documented", "admin coverage manifest emitted", "deployment proof blocker disclosed"],
        118: ["security baseline emitted", "auth/network hardening documented", "export rendering safety documented", "crash redaction documented", "independent AppSec blocker disclosed"],
        119: ["preview sandboxing documented", "active content blocking documented", "parser crash isolation documented", "hostile evidence guidance documented", "OS sandbox blocker disclosed"],
        120: ["dependency inventory emitted", "vulnerability scan attempted", "release blocking policy recorded", "dependency monitoring script packaged", "CI scheduled scan blocker disclosed"],
    }
    trusted_checks = {
        112: "trusted release notes CI gate diff pass",
        113: "trusted LTS/hotfix policy diff pass",
        114: "trusted support desk SLA diff pass",
        115: "trusted training delivery diff pass",
        116: "trusted quickstart lab run diff pass",
        117: "trusted admin deployment proof diff pass",
    }
    report_grade_checks = {
        112: (
            "release notes report-grade validation plan",
            "release notes report-grade ready slots",
        ),
        113: (
            "LTS/hotfix report-grade validation plan",
            "LTS/hotfix report-grade ready slots",
        ),
        114: (
            "support SLA report-grade validation plan",
            "support SLA report-grade ready slots",
        ),
        115: (
            "training delivery report-grade validation plan",
            "training delivery report-grade ready slots",
        ),
        116: (
            "quickstart lab report-grade validation plan",
            "quickstart lab report-grade ready slots",
        ),
        117: (
            "admin deployment report-grade validation plan",
            "admin deployment report-grade ready slots",
        ),
    }
    gates = []
    for number, checks in checks_by_item.items():
        satisfied = list(checks)
        evidence_manifest = (evidence_manifests or {}).get(str(number), {})
        report_grade_plan = (report_grade_validation_plans or {}).get(str(number), {})
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("operations evidence manifest hash emitted")
        if evidence_manifest.get("evidence_slots"):
            satisfied.append("operations evidence slots emitted")
        if evidence_manifest.get("document_evidence_matrix_hash"):
            satisfied.append("operations document evidence matrix hash emitted")
        if report_grade_plan and number in report_grade_checks:
            plan_check, ready_check = report_grade_checks[number]
            if report_grade_plan.get("validation_plan_hash"):
                satisfied.append(plan_check)
            if int(report_grade_plan.get("ready_slot_count") or 0) > 0:
                satisfied.append(ready_check)
        if trusted_diffs and trusted_diffs.get(number, {}).get("status") == "pass" and number in trusted_checks:
            satisfied.append(trusted_checks[number])
        evidence_refs = ["rapidtriage-portable.zip", "docs operations package", "scripts/check-dependencies.py"]
        if report_grade_plan.get("validation_plan_hash"):
            evidence_refs.append(
                f"operations_document_{number}_report_grade_validation_plan_sha256:{report_grade_plan['validation_plan_hash']}"
            )
            evidence_refs.append(
                f"operations_document_{number}_report_grade_ready_slots:{report_grade_plan.get('ready_slot_count')}"
            )
            evidence_refs.append(
                f"operations_document_{number}_report_grade_blocking_slots:{report_grade_plan.get('blocking_slot_count')}"
            )
        gates.append(
            build_accuracy_gate(
                number,
                satisfied_checks=satisfied,
                evidence_refs=evidence_refs,
            )
        )
    return gates


def release_operations_functional_priority_profiles() -> list[dict[str, object]]:
    return [
        {
            "batch_id": FUNCTIONAL_OPERATIONS_BATCH_ID,
            "item_number": 66,
            "implementation_track": "admin-guide",
            "status": "packaged-admin-guide-deployment-proof-required",
            "documents": ["docs/rapidtriage-admin-deployment-guide.md"],
            "implemented_controls": {
                "install_guidance_documented": True,
                "update_guidance_documented": True,
                "auth_network_guidance_documented": True,
                "backup_restore_guidance_documented": True,
                "logging_security_dependency_guidance_documented": True,
                "evidence_handling_guidance_documented": True,
                "admin_guide_coverage_manifest_declared": True,
            },
            "failed_validation_check_ids": [
                "fresh-admin-deployment-proof-not-attached",
                "operator-acceptance-signoff-not-attached",
            ],
            "ready_for_commercial_release": False,
        },
        {
            "batch_id": FUNCTIONAL_OPERATIONS_BATCH_ID,
            "item_number": 67,
            "implementation_track": "training-lab",
            "status": "curriculum-packaged-real-lab-run-required",
            "documents": [
                "docs/rapidtriage-training-curriculum.md",
                "docs/rapidtriage-windows-quickstart.md",
                "docs/rapidtriage-macos-linux-quickstart.md",
            ],
            "implemented_controls": {
                "sample_case_workflow_documented": True,
                "ingest_search_viewer_review_report_steps_documented": True,
                "manifest_verification_documented": True,
                "training_lab_workflow_manifest_emitted_by_sample_run": True,
                "analyst_curriculum_documented": True,
                "admin_curriculum_documented": True,
            },
            "failed_validation_check_ids": [
                "real-training-run-log-not-attached",
                "analyst-scoring-rubric-results-not-attached",
            ],
            "ready_for_commercial_release": False,
        },
        {
            "batch_id": FUNCTIONAL_OPERATIONS_BATCH_ID,
            "item_number": 68,
            "implementation_track": "support-process",
            "status": "sla-template-packaged-staffed-desk-required",
            "documents": ["docs/rapidtriage-support-sla.md"],
            "implemented_controls": {
                "support_sla_documented": True,
                "severity_levels_documented": True,
                "response_targets_documented": True,
                "secure_evidence_intake_required": True,
                "emergency_patch_policy_documented": True,
                "support_process_readiness_manifest_declared": True,
            },
            "failed_validation_check_ids": [
                "staffed-support-desk-not-attached",
                "contractual-sla-evidence-not-attached",
                "secure-intake-runbook-signoff-not-attached",
            ],
            "ready_for_commercial_release": False,
        },
        {
            "batch_id": FUNCTIONAL_OPERATIONS_BATCH_ID,
            "item_number": 69,
            "implementation_track": "release-discipline",
            "status": "release-templates-packaged-ci-gates-required",
            "documents": [
                "docs/rapidtriage-release-notes-template.md",
                "docs/rapidtriage-known-limitations.md",
                "docs/rapidtriage-lts-hotfix-policy.md",
            ],
            "implemented_controls": {
                "release_notes_template_packaged": True,
                "known_limits_document_packaged": True,
                "migration_notes_required": True,
                "validation_state_required": True,
                "checksums_generated": True,
                "smoke_logs_required": True,
                "release_discipline_manifest_declared": True,
            },
            "failed_validation_check_ids": [
                "release-notes-ci-gate-not-attached",
                "required-smoke-logs-not-attached",
                "migration-note-review-not-attached",
            ],
            "ready_for_commercial_release": False,
        },
        {
            "batch_id": FUNCTIONAL_OPERATIONS_BATCH_ID,
            "item_number": 70,
            "implementation_track": "external-blocker-ledger",
            "status": "blockers-explicit-not-complete",
            "documents": [
                "release-manifest.json",
                "packaging-plan.json",
                "rapidtriage-commercial-readiness.json",
            ],
            "implemented_controls": {
                "independent_validation_blocker_tracked": True,
                "large_hardware_test_blocker_tracked": True,
                "code_signing_blocker_tracked": True,
                "notarization_blocker_tracked": True,
                "staffed_support_blocker_tracked": True,
                "commercial_claim_guard_present": True,
                "external_blocker_ledger_manifest_declared": True,
            },
            "failed_validation_check_ids": [
                "independent-validation-not-attached",
                "large-hardware-test-evidence-not-attached",
                "code-signing-not-attached",
                "notarization-not-attached",
                "staffed-support-not-attached",
            ],
            "ready_for_commercial_release": False,
        },
    ]
