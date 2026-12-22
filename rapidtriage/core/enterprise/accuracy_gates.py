"""Core accuracy gates per enterprise control."""

from __future__ import annotations

from collections.abc import Mapping

from ..forensic_accuracy import build_accuracy_gate


def crash_reporting_policy_core_accuracy_gates() -> list[dict[str, object]]:
    return [
        build_accuracy_gate(
            105,
            satisfied_checks=[
                "local crash report written",
                "sensitive context redacted",
                "runtime metadata captured",
                "no-upload policy recorded",
                "operator export limitation disclosed",
            ],
            evidence_refs=["enterprise_policy.crash_reporting"],
        )
    ]


def telemetry_core_accuracy_gates(
    trusted_diff: Mapping[str, object] | None = None,
    evidence_manifest: Mapping[str, object] | None = None,
    deployment_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "telemetry disabled recorded",
        "evidence/crash upload disabled recorded",
        "localhost default recorded",
        "remote auth token requirement recorded",
        "local-only limitation disclosed",
    ]
    if evidence_manifest:
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("local-only evidence manifest hash emitted")
        if evidence_manifest.get("local_only_evidence_slots"):
            satisfied.append("local-only evidence slots emitted")
        if evidence_manifest.get("control_evidence_matrix_hash"):
            satisfied.append("local-only control evidence matrix hash emitted")
    if deployment_manifest:
        if deployment_manifest.get("manifest_hash"):
            satisfied.append("local-only deployment manifest hash emitted")
        if deployment_manifest.get("upload_surfaces"):
            satisfied.append("local-only upload surface inventory emitted")
        if deployment_manifest.get("known_outbound_endpoint_count") == 0:
            satisfied.append("known outbound endpoint inventory empty")
    if report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_hash"):
            satisfied.append("local-only report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("local-only report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted local-only deployment policy diff pass")
    evidence_refs = ["enterprise_policy.telemetry", "enterprise_policy.network"]
    if deployment_manifest and deployment_manifest.get("manifest_hash"):
        evidence_refs.append(f"local_only_deployment_manifest_sha256:{deployment_manifest['manifest_hash']}")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        evidence_refs.append(
            f"local_only_report_grade_validation_plan_sha256:{report_grade_validation_plan['validation_plan_hash']}"
        )
        evidence_refs.append(
            f"local_only_report_grade_ready_slots:{report_grade_validation_plan.get('ready_slot_count')}"
        )
        evidence_refs.append(
            f"local_only_report_grade_blocking_slots:{report_grade_validation_plan.get('blocking_slot_count')}"
        )
    return [
        build_accuracy_gate(
            106,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def license_activation_core_accuracy_gates(
    license_record: dict[str, object],
    trusted_diff: Mapping[str, object] | None = None,
    evidence_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "license requirement state recorded",
        "network activation disabled recorded",
        "evidence-touch false recorded",
        "paid activation blocker disclosed",
    ]
    if license_record.get("sha256") or license_record.get("status") in {"not-required", "operator-provided-file-missing", "operator-provided-file-unreadable"}:
        satisfied.append("offline license hash captured when present")
    if evidence_manifest:
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("license evidence manifest hash emitted")
        if evidence_manifest.get("license_evidence_slots"):
            satisfied.append("license evidence slots emitted")
        if evidence_manifest.get("control_evidence_matrix_hash"):
            satisfied.append("license control evidence matrix hash emitted")
    if report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_hash"):
            satisfied.append("license report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("license report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted license authority diff pass")
    evidence_refs = [f"license_status:{license_record.get('status', 'not-required')}"]
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        evidence_refs.append(
            f"license_report_grade_validation_plan_sha256:{report_grade_validation_plan['validation_plan_hash']}"
        )
        evidence_refs.append(
            f"license_report_grade_ready_slots:{report_grade_validation_plan.get('ready_slot_count')}"
        )
        evidence_refs.append(
            f"license_report_grade_blocking_slots:{report_grade_validation_plan.get('blocking_slot_count')}"
        )
    return [
        build_accuracy_gate(
            107,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def rbac_core_accuracy_gates(
    active_role: str,
    active_permissions: list[str],
    trusted_diff: Mapping[str, object] | None = None,
    evidence_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "role matrix emitted",
        "active role evaluated",
        "active permissions emitted",
        "export controls recorded",
        "per-action enforcement blocker disclosed",
    ]
    if evidence_manifest:
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("rbac evidence manifest hash emitted")
        if evidence_manifest.get("rbac_evidence_slots"):
            satisfied.append("rbac evidence slots emitted")
        if evidence_manifest.get("control_evidence_matrix_hash"):
            satisfied.append("rbac control evidence matrix hash emitted")
    if report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_hash"):
            satisfied.append("rbac report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("rbac report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted RBAC enforcement diff pass")
    evidence_refs = [f"active_role:{active_role}", f"permission_count:{len(active_permissions)}"]
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        evidence_refs.append(
            f"rbac_report_grade_validation_plan_sha256:{report_grade_validation_plan['validation_plan_hash']}"
        )
        evidence_refs.append(f"rbac_report_grade_ready_slots:{report_grade_validation_plan.get('ready_slot_count')}")
        evidence_refs.append(
            f"rbac_report_grade_blocking_slots:{report_grade_validation_plan.get('blocking_slot_count')}"
        )
    return [
        build_accuracy_gate(
            108,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def multi_user_case_server_core_accuracy_gates(
    trusted_diff: Mapping[str, object] | None = None,
    evidence_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "multi-user disabled state recorded",
        "network guardrails emitted",
        "identity provider requirement recorded",
        "locking/conflict requirement recorded",
        "security review blocker disclosed",
    ]
    if evidence_manifest:
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("multi-user evidence manifest hash emitted")
        if evidence_manifest.get("multi_user_evidence_slots"):
            satisfied.append("multi-user evidence slots emitted")
        if evidence_manifest.get("control_evidence_matrix_hash"):
            satisfied.append("multi-user control evidence matrix hash emitted")
    if report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_hash"):
            satisfied.append("multi-user report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("multi-user report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted multi-user server review diff pass")
    evidence_refs = ["enterprise_policy.multi_user_case_server"]
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        evidence_refs.append(
            f"multi_user_report_grade_validation_plan_sha256:{report_grade_validation_plan['validation_plan_hash']}"
        )
        evidence_refs.append(
            f"multi_user_report_grade_ready_slots:{report_grade_validation_plan.get('ready_slot_count')}"
        )
        evidence_refs.append(
            f"multi_user_report_grade_blocking_slots:{report_grade_validation_plan.get('blocking_slot_count')}"
        )
    return [
        build_accuracy_gate(
            109,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def collaboration_audit_core_accuracy_gates(
    trusted_diff: Mapping[str, object] | None = None,
    evidence_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "audit trail scope recorded",
        "recorded fields listed",
        "tamper evidence linkage recorded",
        "identity model caveat recorded",
        "multi-user conflict blocker disclosed",
    ]
    if evidence_manifest:
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("collaboration audit evidence manifest hash emitted")
        if evidence_manifest.get("collaboration_audit_evidence_slots"):
            satisfied.append("collaboration audit evidence slots emitted")
        if evidence_manifest.get("control_evidence_matrix_hash"):
            satisfied.append("collaboration audit control evidence matrix hash emitted")
    if report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_hash"):
            satisfied.append("collaboration audit report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("collaboration audit report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted collaboration audit diff pass")
    evidence_refs = ["enterprise_policy.collaboration_audit_trail"]
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        evidence_refs.append(
            f"collaboration_audit_report_grade_validation_plan_sha256:{report_grade_validation_plan['validation_plan_hash']}"
        )
        evidence_refs.append(
            f"collaboration_audit_report_grade_ready_slots:{report_grade_validation_plan.get('ready_slot_count')}"
        )
        evidence_refs.append(
            f"collaboration_audit_report_grade_blocking_slots:{report_grade_validation_plan.get('blocking_slot_count')}"
        )
    return [
        build_accuracy_gate(
            110,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def security_hardening_core_accuracy_gates(
    trusted_diff: Mapping[str, object] | None = None,
    evidence_manifest: Mapping[str, object] | None = None,
    baseline_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "security baseline emitted",
        "auth/network hardening documented",
        "export rendering safety documented",
        "crash redaction documented",
        "independent AppSec blocker disclosed",
    ]
    if evidence_manifest:
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("security hardening evidence manifest hash emitted")
        if evidence_manifest.get("security_hardening_evidence_slots"):
            satisfied.append("security hardening evidence slots emitted")
        if evidence_manifest.get("control_evidence_matrix_hash"):
            satisfied.append("security hardening control evidence matrix hash emitted")
    if baseline_manifest:
        if baseline_manifest.get("manifest_hash"):
            satisfied.append("security hardening baseline manifest hash emitted")
        if baseline_manifest.get("controls"):
            satisfied.append("security hardening control inventory emitted")
    if report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_hash"):
            satisfied.append("security hardening report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("security hardening report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted independent AppSec review diff pass")
    evidence_refs = ["enterprise_policy.security_hardening", "docs/rapidtriage-security-policy.md"]
    if baseline_manifest and baseline_manifest.get("manifest_hash"):
        evidence_refs.append(f"security_hardening_baseline_manifest_sha256:{baseline_manifest['manifest_hash']}")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        evidence_refs.append(
            "security_hardening_report_grade_validation_plan_sha256:"
            f"{report_grade_validation_plan['validation_plan_hash']}"
        )
        evidence_refs.append(
            f"security_hardening_report_grade_ready_slots:{report_grade_validation_plan.get('ready_slot_count')}"
        )
        evidence_refs.append(
            f"security_hardening_report_grade_blocking_slots:{report_grade_validation_plan.get('blocking_slot_count')}"
        )
    return [
        build_accuracy_gate(
            118,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def malicious_evidence_sandbox_core_accuracy_gates(
    trusted_diff: Mapping[str, object] | None = None,
    evidence_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = [
        "preview sandboxing documented",
        "active content blocking documented",
        "parser crash isolation documented",
        "hostile evidence guidance documented",
        "OS sandbox blocker disclosed",
    ]
    if evidence_manifest:
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("malicious sandbox evidence manifest hash emitted")
        if evidence_manifest.get("malicious_sandbox_evidence_slots"):
            satisfied.append("malicious sandbox evidence slots emitted")
        if evidence_manifest.get("control_evidence_matrix_hash"):
            satisfied.append("malicious sandbox control evidence matrix hash emitted")
    if report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_hash"):
            satisfied.append("malicious sandbox report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("malicious sandbox report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted malicious evidence sandbox corpus diff pass")
    evidence_refs = ["enterprise_policy.security_hardening", "docs/rapidtriage-admin-deployment-guide.md"]
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        evidence_refs.append(
            "malicious_sandbox_report_grade_validation_plan_sha256:"
            f"{report_grade_validation_plan['validation_plan_hash']}"
        )
        evidence_refs.append(
            f"malicious_sandbox_report_grade_ready_slots:{report_grade_validation_plan.get('ready_slot_count')}"
        )
        evidence_refs.append(
            f"malicious_sandbox_report_grade_blocking_slots:{report_grade_validation_plan.get('blocking_slot_count')}"
        )
    return [
        build_accuracy_gate(
            119,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]
