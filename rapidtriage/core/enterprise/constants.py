"""Gap ids, blocker catalogs, plan versions and trusted tools of the enterprise policy."""

from __future__ import annotations

CRASH_REPORTING_GAP_ID = "#105"
LOCAL_ONLY_ENTERPRISE_GAP_ID = "#106"
LICENSE_ACTIVATION_GAP_ID = "#107"
RBAC_GAP_ID = "#108"
MULTI_USER_CASE_SERVER_GAP_ID = "#109"
COLLABORATION_AUDIT_TRAIL_GAP_ID = "#110"
LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106 = "trusted-local-only-deployment-policy-diff-missing"
LOCAL_ONLY_REPORT_GRADE_VALIDATION_PLAN_VERSION = "local-only-enterprise-report-grade-validation-plan-v1"
LOCAL_ONLY_REPORT_GRADE_BLOCKERS = [
    LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106,
    "network-egress-smoke-required",
    "remote-bind-auth-smoke-required",
    "deployment-policy-signoff-required",
    "release-host-local-only-smoke-required",
    "independent-network-egress-review-required",
]
LICENSE_TRUSTED_DIFF_BLOCKER_107 = "trusted-license-authority-diff-missing"
LICENSE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "license-activation-report-grade-validation-plan-v1"
LICENSE_REPORT_GRADE_BLOCKERS = [
    LICENSE_TRUSTED_DIFF_BLOCKER_107,
    "offline-activation-smoke-required",
    "license-evidence-touch-audit-required",
    "paid-flow-decision-signoff-required",
    "release-host-license-policy-smoke-required",
    "independent-license-authority-review-required",
    "license-key-custody-review-required",
]
RBAC_TRUSTED_DIFF_BLOCKER_108 = "trusted-rbac-enforcement-diff-missing"
RBAC_REPORT_GRADE_VALIDATION_PLAN_VERSION = "rbac-enforcement-report-grade-validation-plan-v1"
RBAC_REPORT_GRADE_BLOCKERS = [
    RBAC_TRUSTED_DIFF_BLOCKER_108,
    "per-action-rbac-enforcement-test-required",
    "export-control-enforcement-test-required",
    "role-matrix-signoff-required",
    "multi-user-identity-binding-required",
    "release-host-rbac-smoke-required",
    "independent-rbac-review-required",
]
MULTI_USER_TRUSTED_DIFF_BLOCKER_109 = "trusted-multi-user-server-review-diff-missing"
MULTI_USER_REPORT_GRADE_VALIDATION_PLAN_VERSION = "multi-user-server-report-grade-validation-plan-v1"
MULTI_USER_REPORT_GRADE_BLOCKERS = [
    MULTI_USER_TRUSTED_DIFF_BLOCKER_109,
    "multi-user-server-implementation-required",
    "identity-provider-smoke-required",
    "case-locking-conflict-test-required",
    "concurrency-migration-test-required",
    "security-architecture-review-required",
    "release-host-multi-user-smoke-required",
]
COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110 = "trusted-collaboration-audit-diff-missing"
COLLABORATION_AUDIT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "collaboration-audit-report-grade-validation-plan-v1"
COLLABORATION_AUDIT_REPORT_GRADE_BLOCKERS = [
    COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110,
    "append-only-audit-enforcement-required",
    "identity-attribution-review-required",
    "collaboration-conflict-test-required",
    "multi-user-conflict-handling-required",
    "release-host-collaboration-audit-smoke-required",
    "independent-collaboration-audit-review-required",
]
ENTERPRISE_TRUSTED_TOOLS = {
    "local-only-deployment-policy",
    "license-authority-review",
    "rbac-enforcement-test",
    "multi-user-server-security-review",
    "collaboration-audit-review",
}
SECURITY_HARDENING_REVIEW_GAP_ID = "#118"
MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID = "#119"
SECURITY_HARDENING_TRUSTED_DIFF_BLOCKER_118 = "trusted-security-hardening-review-diff-missing"
MALICIOUS_SANDBOX_TRUSTED_DIFF_BLOCKER_119 = "trusted-malicious-evidence-sandbox-diff-missing"
SECURITY_HARDENING_REPORT_GRADE_VALIDATION_PLAN_VERSION = "security-hardening-report-grade-validation-plan-v1"
SECURITY_HARDENING_REPORT_GRADE_BLOCKERS = [
    SECURITY_HARDENING_TRUSTED_DIFF_BLOCKER_118,
    "independent-appsec-review-required",
    "threat-model-review-required",
    "path-traversal-test-required",
    "auth-network-hardening-review-required",
    "export-rendering-safety-test-required",
    "crash-redaction-review-required",
    "parser-safety-review-required",
    "release-host-hardening-smoke-required",
]
MALICIOUS_SANDBOX_REPORT_GRADE_VALIDATION_PLAN_VERSION = "malicious-evidence-sandbox-report-grade-validation-plan-v1"
MALICIOUS_SANDBOX_REPORT_GRADE_BLOCKERS = [
    MALICIOUS_SANDBOX_TRUSTED_DIFF_BLOCKER_119,
    "os-level-parser-sandbox-required",
    "malicious-corpus-validation-required",
    "active-content-renderer-test-required",
    "parser-crash-isolation-test-required",
    "preview-sandbox-escape-test-required",
    "quarantine-workflow-test-required",
    "release-host-malicious-sandbox-smoke-required",
    "independent-malicious-evidence-review-required",
]
SECURITY_OPERATIONS_TRUSTED_TOOLS = {
    "independent-appsec-review",
    "malicious-evidence-sandbox-corpus",
}
FUNCTIONAL_OPS_BATCH_ID = "commercial-uplift-061-065"
