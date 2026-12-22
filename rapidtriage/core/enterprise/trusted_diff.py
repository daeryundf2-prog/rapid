"""Comparison of enterprise controls with a trusted review."""

from __future__ import annotations

import json
from collections.abc import Mapping

from .constants import (
    COLLABORATION_AUDIT_TRAIL_GAP_ID,
    COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110,
    ENTERPRISE_TRUSTED_TOOLS,
    LICENSE_ACTIVATION_GAP_ID,
    LICENSE_TRUSTED_DIFF_BLOCKER_107,
    LOCAL_ONLY_ENTERPRISE_GAP_ID,
    LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106,
    MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
    MALICIOUS_SANDBOX_TRUSTED_DIFF_BLOCKER_119,
    MULTI_USER_CASE_SERVER_GAP_ID,
    MULTI_USER_TRUSTED_DIFF_BLOCKER_109,
    RBAC_GAP_ID,
    RBAC_TRUSTED_DIFF_BLOCKER_108,
    SECURITY_HARDENING_REVIEW_GAP_ID,
    SECURITY_HARDENING_TRUSTED_DIFF_BLOCKER_118,
    SECURITY_OPERATIONS_TRUSTED_TOOLS,
)


def missing_enterprise_trusted_diff(number: int) -> dict[str, object]:
    gap_ids = {
        106: LOCAL_ONLY_ENTERPRISE_GAP_ID,
        107: LICENSE_ACTIVATION_GAP_ID,
        108: RBAC_GAP_ID,
        109: MULTI_USER_CASE_SERVER_GAP_ID,
        110: COLLABORATION_AUDIT_TRAIL_GAP_ID,
    }
    blockers = {
        106: LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106,
        107: LICENSE_TRUSTED_DIFF_BLOCKER_107,
        108: RBAC_TRUSTED_DIFF_BLOCKER_108,
        109: MULTI_USER_TRUSTED_DIFF_BLOCKER_109,
        110: COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110,
    }
    trusted_tools = {
        106: "local-only-deployment-policy",
        107: "license-authority-review",
        108: "rbac-enforcement-test",
        109: "multi-user-server-security-review",
        110: "collaboration-audit-review",
    }
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [gap_ids[number]],
        "blocker": blockers[number],
        "required_trusted_tool": trusted_tools[number],
    }


def build_enterprise_trusted_diff(
    number: int,
    rapid_payload: Mapping[str, object],
    trusted_payload: Mapping[str, object],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    gap_ids = {
        106: LOCAL_ONLY_ENTERPRISE_GAP_ID,
        107: LICENSE_ACTIVATION_GAP_ID,
        108: RBAC_GAP_ID,
        109: MULTI_USER_CASE_SERVER_GAP_ID,
        110: COLLABORATION_AUDIT_TRAIL_GAP_ID,
    }
    blockers = {
        106: LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106,
        107: LICENSE_TRUSTED_DIFF_BLOCKER_107,
        108: RBAC_TRUSTED_DIFF_BLOCKER_108,
        109: MULTI_USER_TRUSTED_DIFF_BLOCKER_109,
        110: COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110,
    }
    compared_fields = {
        106: ["enabled", "evidence_uploads", "crash_uploads", "default"],
        107: ["required", "status", "license_sha256", "evidence_touch", "network_activation"],
        108: ["active_role", "active_permissions", "permission_matrix", "export_controls"],
        109: ["enabled", "status", "guardrails", "required_before_enablement"],
        110: ["status", "recorded_fields", "tamper_evidence", "identity_model"],
    }[number]
    optional_manifest_fields = {
        106: [
            "local_only_evidence_manifest_hash",
            "local_only_evidence_slots",
            "local_only_deployment_manifest_hash",
            "local_only_report_grade_validation_plan_hash",
            "control_evidence_matrix_hash",
        ],
        107: [
            "license_evidence_manifest_hash",
            "license_evidence_slots",
            "license_report_grade_validation_plan_hash",
            "control_evidence_matrix_hash",
        ],
        108: [
            "rbac_evidence_manifest_hash",
            "rbac_evidence_slots",
            "rbac_report_grade_validation_plan_hash",
            "control_evidence_matrix_hash",
        ],
        109: [
            "multi_user_evidence_manifest_hash",
            "multi_user_evidence_slots",
            "multi_user_report_grade_validation_plan_hash",
            "control_evidence_matrix_hash",
        ],
        110: [
            "collaboration_audit_evidence_manifest_hash",
            "collaboration_audit_evidence_slots",
            "collaboration_audit_report_grade_validation_plan_hash",
            "control_evidence_matrix_hash",
        ],
    }[number]
    compared_fields = list(compared_fields)
    for field in optional_manifest_fields:
        if field in rapid_payload or field in trusted_payload:
            compared_fields.append(field)
    mismatches = []
    for field in compared_fields:
        rapid_value = normalize_enterprise_trusted_value(rapid_payload.get(field))
        trusted_value = normalize_enterprise_trusted_value(trusted_payload.get(field))
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    status = "pass" if not mismatches and trusted_tool in ENTERPRISE_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [gap_ids[number]],
        "compared_fields": compared_fields,
        "mismatches": mismatches,
        "blocker": None if status == "pass" else blockers[number],
    }


def normalize_enterprise_trusted_value(value: object) -> object:
    if isinstance(value, list):
        return sorted(json.dumps(item, ensure_ascii=False, sort_keys=True, default=str) for item in value)
    if isinstance(value, Mapping):
        return json.dumps(dict(value), ensure_ascii=False, sort_keys=True, default=str)
    return value


def missing_security_operations_trusted_diff(number: int) -> dict[str, object]:
    gap_ids = {
        118: SECURITY_HARDENING_REVIEW_GAP_ID,
        119: MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
    }
    blockers = {
        118: SECURITY_HARDENING_TRUSTED_DIFF_BLOCKER_118,
        119: MALICIOUS_SANDBOX_TRUSTED_DIFF_BLOCKER_119,
    }
    trusted_tools = {
        118: "independent-appsec-review",
        119: "malicious-evidence-sandbox-corpus",
    }
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [gap_ids[number]],
        "blocker": blockers[number],
        "required_trusted_tool": trusted_tools[number],
    }


def build_security_operations_trusted_diff(
    number: int,
    rapid_payload: Mapping[str, object],
    trusted_payload: Mapping[str, object],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    gap_ids = {
        118: SECURITY_HARDENING_REVIEW_GAP_ID,
        119: MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
    }
    blockers = {
        118: SECURITY_HARDENING_TRUSTED_DIFF_BLOCKER_118,
        119: MALICIOUS_SANDBOX_TRUSTED_DIFF_BLOCKER_119,
    }
    compared_fields = ["status", "preview_sandboxing", "parser_sandboxing", "independent_review_required"]
    optional_fields = {
        118: [
            "security_hardening_evidence_manifest_hash",
            "security_hardening_evidence_slots",
            "security_hardening_baseline_manifest_hash",
            "security_hardening_report_grade_validation_plan_hash",
            "control_evidence_matrix_hash",
        ],
        119: [
            "malicious_sandbox_evidence_manifest_hash",
            "malicious_sandbox_evidence_slots",
            "malicious_sandbox_report_grade_validation_plan_hash",
            "control_evidence_matrix_hash",
        ],
    }[number]
    compared_fields = list(compared_fields)
    for field in optional_fields:
        if field in rapid_payload or field in trusted_payload:
            compared_fields.append(field)
    mismatches = []
    for field in compared_fields:
        rapid_value = normalize_enterprise_trusted_value(rapid_payload.get(field))
        trusted_value = normalize_enterprise_trusted_value(trusted_payload.get(field))
        if rapid_value != trusted_value:
            mismatches.append({"field": field, "rapid": rapid_value, "trusted": trusted_value})
    status = "pass" if not mismatches and trusted_tool in SECURITY_OPERATIONS_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [gap_ids[number]],
        "compared_fields": compared_fields,
        "mismatches": mismatches,
        "blocker": None if status == "pass" else blockers[number],
    }
