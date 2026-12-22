"""Core accuracy gates per enterprise control."""

from __future__ import annotations

from collections.abc import Mapping

from ..forensic_accuracy import build_accuracy_gate


def _manifest_checks(label: str, slots_key: str, manifest: Mapping[str, object] | None) -> list[str]:
    if not manifest:
        return []
    checks = {
        "manifest_hash": f"{label} evidence manifest hash emitted",
        slots_key: f"{label} evidence slots emitted",
        "control_evidence_matrix_hash": f"{label} control evidence matrix hash emitted",
    }
    return [check for key, check in checks.items() if manifest.get(key)]


def _plan_checks(label: str, plan: Mapping[str, object] | None) -> list[str]:
    if not plan:
        return []
    checks = [f"{label} report-grade validation plan"] if plan.get("validation_plan_hash") else []
    if int(plan.get("ready_slot_count") or 0) > 0:
        checks.append(f"{label} report-grade ready slots")
    return checks


def _plan_refs(prefix: str, plan: Mapping[str, object] | None) -> list[str]:
    if not plan or not plan.get("validation_plan_hash"):
        return []
    return [
        f"{prefix}_report_grade_validation_plan_sha256:{plan['validation_plan_hash']}",
        f"{prefix}_report_grade_ready_slots:{plan.get('ready_slot_count')}",
        f"{prefix}_report_grade_blocking_slots:{plan.get('blocking_slot_count')}",
    ]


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
        "local telemetry recording state recorded",
        "evidence/crash upload disabled recorded",
        "localhost default recorded",
        "remote auth token requirement recorded",
        "local-only limitation disclosed",
    ]
    satisfied.extend(_manifest_checks("local-only", "local_only_evidence_slots", evidence_manifest))
    if deployment_manifest:
        if deployment_manifest.get("manifest_hash"):
            satisfied.append("local-only deployment manifest hash emitted")
        if deployment_manifest.get("upload_surfaces"):
            satisfied.append("local-only upload surface inventory emitted")
        if deployment_manifest.get("known_outbound_endpoint_count") == 0:
            satisfied.append("known outbound endpoint inventory empty")
    satisfied.extend(_plan_checks("local-only", report_grade_validation_plan))
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted local-only deployment policy diff pass")
    evidence_refs = ["enterprise_policy.telemetry", "enterprise_policy.network"]
    if deployment_manifest and deployment_manifest.get("manifest_hash"):
        evidence_refs.append(f"local_only_deployment_manifest_sha256:{deployment_manifest['manifest_hash']}")
    evidence_refs.extend(_plan_refs("local_only", report_grade_validation_plan))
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
    satisfied.extend(_manifest_checks("license", "license_evidence_slots", evidence_manifest))
    satisfied.extend(_plan_checks("license", report_grade_validation_plan))
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted license authority diff pass")
    evidence_refs = [f"license_status:{license_record.get('status', 'not-required')}"]
    evidence_refs.extend(_plan_refs("license", report_grade_validation_plan))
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
    satisfied.extend(_manifest_checks("rbac", "rbac_evidence_slots", evidence_manifest))
    satisfied.extend(_plan_checks("rbac", report_grade_validation_plan))
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted RBAC enforcement diff pass")
    evidence_refs = [f"active_role:{active_role}", f"permission_count:{len(active_permissions)}"]
    evidence_refs.extend(_plan_refs("rbac", report_grade_validation_plan))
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
    satisfied.extend(_manifest_checks("multi-user", "multi_user_evidence_slots", evidence_manifest))
    satisfied.extend(_plan_checks("multi-user", report_grade_validation_plan))
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted multi-user server review diff pass")
    evidence_refs = ["enterprise_policy.multi_user_case_server"]
    evidence_refs.extend(_plan_refs("multi_user", report_grade_validation_plan))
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
    satisfied.extend(_manifest_checks("collaboration audit", "collaboration_audit_evidence_slots", evidence_manifest))
    satisfied.extend(_plan_checks("collaboration audit", report_grade_validation_plan))
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted collaboration audit diff pass")
    evidence_refs = ["enterprise_policy.collaboration_audit_trail"]
    evidence_refs.extend(_plan_refs("collaboration_audit", report_grade_validation_plan))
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
    satisfied.extend(_manifest_checks("security hardening", "security_hardening_evidence_slots", evidence_manifest))
    if baseline_manifest:
        if baseline_manifest.get("manifest_hash"):
            satisfied.append("security hardening baseline manifest hash emitted")
        if baseline_manifest.get("controls"):
            satisfied.append("security hardening control inventory emitted")
    satisfied.extend(_plan_checks("security hardening", report_grade_validation_plan))
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted independent AppSec review diff pass")
    evidence_refs = ["enterprise_policy.security_hardening", "docs/rapidtriage-security-policy.md"]
    if baseline_manifest and baseline_manifest.get("manifest_hash"):
        evidence_refs.append(f"security_hardening_baseline_manifest_sha256:{baseline_manifest['manifest_hash']}")
    evidence_refs.extend(_plan_refs("security_hardening", report_grade_validation_plan))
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
    satisfied.extend(_manifest_checks("malicious sandbox", "malicious_sandbox_evidence_slots", evidence_manifest))
    satisfied.extend(_plan_checks("malicious sandbox", report_grade_validation_plan))
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted malicious evidence sandbox corpus diff pass")
    evidence_refs = ["enterprise_policy.security_hardening", "docs/rapidtriage-admin-deployment-guide.md"]
    evidence_refs.extend(_plan_refs("malicious_sandbox", report_grade_validation_plan))
    return [
        build_accuracy_gate(
            119,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]
