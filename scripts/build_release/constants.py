"""Gap ids, blockers, plan versions and trusted tools of the release evidence."""

from __future__ import annotations

WINDOWS_SIGNED_INSTALLER_GAP_ID = "#101"
MACOS_NOTARIZED_PACKAGE_GAP_ID = "#102"
LINUX_PACKAGE_GAP_ID = "#103"
AUTO_UPDATE_CHANNEL_GAP_ID = "#104"
WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101 = "trusted-windows-signing-evidence-diff-missing"
WINDOWS_SIGNING_REPORT_GRADE_VALIDATION_PLAN_VERSION = "windows-signing-report-grade-validation-plan-v1"
WINDOWS_SIGNING_REPORT_GRADE_BLOCKERS = [
    WINDOWS_SIGNING_TRUSTED_DIFF_BLOCKER_101,
    "authenticode-signature-required",
    "timestamp-authority-proof-required",
    "fresh-windows-smoke-required",
    "installer-wrapper-build-log-required",
    "certificate-chain-verification-required",
    "windows-defender-smartscreen-review-required",
]
MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102 = "trusted-macos-notarization-evidence-diff-missing"
MACOS_NOTARIZATION_REPORT_GRADE_VALIDATION_PLAN_VERSION = "macos-notarization-report-grade-validation-plan-v1"
MACOS_NOTARIZATION_REPORT_GRADE_BLOCKERS = [
    MACOS_NOTARIZATION_TRUSTED_DIFF_BLOCKER_102,
    "codesign-verification-required",
    "notarytool-submission-proof-required",
    "notarization-ticket-staple-required",
    "gatekeeper-assessment-required",
    "fresh-macos-smoke-required",
    "pkg-dmg-wrapper-build-log-required",
    "apple-developer-id-certificate-required",
]
LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103 = "trusted-linux-package-smoke-diff-missing"
LINUX_PACKAGE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "linux-package-report-grade-validation-plan-v1"
LINUX_PACKAGE_REPORT_GRADE_BLOCKERS = [
    LINUX_PACKAGE_TRUSTED_DIFF_BLOCKER_103,
    "deb-build-log-required",
    "rpm-build-log-required",
    "appimage-build-log-required",
    "clean-container-build-log-required",
    "install-uninstall-smoke-required",
    "dependency-resolution-proof-required",
    "package-signing-policy-required",
]
AUTO_UPDATE_TRUSTED_DIFF_BLOCKER_104 = "trusted-auto-update-channel-diff-missing"
AUTO_UPDATE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "auto-update-report-grade-validation-plan-v1"
AUTO_UPDATE_REPORT_GRADE_BLOCKERS = [
    AUTO_UPDATE_TRUSTED_DIFF_BLOCKER_104,
    "signed-update-manifest-required",
    "hosted-update-channel-required",
    "rollback-test-required",
    "enterprise-disable-smoke-required",
    "update-client-implementation-required",
    "release-artifact-signature-required",
]
DEPLOYMENT_READINESS_MANIFEST_VERSION = "deployment-readiness-matrix-v1"
DEPLOYMENT_READINESS_GAP_IDS = [
    WINDOWS_SIGNED_INSTALLER_GAP_ID,
    MACOS_NOTARIZED_PACKAGE_GAP_ID,
    LINUX_PACKAGE_GAP_ID,
    AUTO_UPDATE_CHANNEL_GAP_ID,
]
RELEASE_PACKAGING_TRUSTED_TOOLS = {
    "authenticode-signature-log",
    "macos-notarization-log",
    "linux-package-smoke-log",
    "signed-update-channel-log",
}
RELEASE_NOTES_CHANGELOG_GAP_ID = "#112"
LTS_HOTFIX_POLICY_GAP_ID = "#113"
SUPPORT_SLA_GAP_ID = "#114"
TRAINING_CURRICULUM_GAP_ID = "#115"
RELEASE_NOTES_REPORT_GRADE_VALIDATION_PLAN_VERSION = "release-notes-report-grade-validation-plan-v1"
LTS_HOTFIX_REPORT_GRADE_VALIDATION_PLAN_VERSION = "lts-hotfix-report-grade-validation-plan-v1"
SUPPORT_SLA_REPORT_GRADE_VALIDATION_PLAN_VERSION = "support-sla-report-grade-validation-plan-v1"
TRAINING_DELIVERY_REPORT_GRADE_VALIDATION_PLAN_VERSION = "training-delivery-report-grade-validation-plan-v1"
QUICKSTART_LAB_REPORT_GRADE_VALIDATION_PLAN_VERSION = "quickstart-lab-report-grade-validation-plan-v1"
ADMIN_DEPLOYMENT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "admin-deployment-report-grade-validation-plan-v1"
OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS = {
    112: "trusted-release-notes-ci-gate-diff-missing",
    113: "trusted-lts-hotfix-policy-diff-missing",
    114: "trusted-support-desk-sla-diff-missing",
    115: "trusted-training-delivery-diff-missing",
    116: "trusted-quickstart-lab-run-diff-missing",
    117: "trusted-admin-deployment-proof-diff-missing",
}
OPERATIONS_DOCUMENT_TRUSTED_TOOLS = {
    "release-notes-ci-gate",
    "lts-hotfix-policy-review",
    "support-desk-sla-attestation",
    "training-delivery-log",
    "quickstart-lab-run-log",
    "admin-deployment-proof",
}
RELEASE_NOTES_REPORT_GRADE_BLOCKERS = [
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[112],
    "ci-changelog-gate-required",
    "release-owner-review-required",
    "migration-note-review-required",
    "validation-state-review-required",
    "checksum-publication-review-required",
    "release-host-smoke-log-required",
    "independent-release-notes-review-required",
]
LTS_HOTFIX_REPORT_GRADE_BLOCKERS = [
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[113],
    "maintained-branch-proof-required",
    "hotfix-backport-validation-required",
    "emergency-patch-drill-required",
    "release-owner-hotfix-signoff-required",
    "lts-branch-policy-review-required",
    "release-host-hotfix-smoke-required",
    "independent-lts-policy-review-required",
]
SUPPORT_SLA_REPORT_GRADE_BLOCKERS = [
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[114],
    "staffed-support-attestation-required",
    "contractual-sla-execution-required",
    "secure-intake-runbook-signoff-required",
    "escalation-rota-required",
    "emergency-parser-hotfix-drill-required",
    "support-ticket-sample-required",
    "release-host-support-flow-smoke-required",
    "independent-support-sla-review-required",
]
TRAINING_DELIVERY_REPORT_GRADE_BLOCKERS = [
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[115],
    "training-delivery-log-required",
    "scoring-rubric-results-required",
    "instructor-signoff-required",
    "trainee-completion-records-required",
    "lab-environment-proof-required",
    "admin-training-delivery-required",
    "validation-exercise-run-required",
    "independent-training-review-required",
]
QUICKSTART_LAB_REPORT_GRADE_BLOCKERS = [
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[116],
    "quickstart-lab-run-log-required",
    "sample-case-expected-output-manifest-required",
    "reviewer-bundle-verification-required",
    "analyst-checklist-signoff-required",
    "cross-platform-lab-run-required",
    "report-export-verification-required",
    "lab-data-hash-manifest-required",
    "independent-quickstart-review-required",
]
ADMIN_DEPLOYMENT_REPORT_GRADE_BLOCKERS = [
    OPERATIONS_DOCUMENT_TRUSTED_DIFF_BLOCKERS[117],
    "fresh-admin-deployment-proof-required",
    "operator-acceptance-signoff-required",
    "clean-machine-install-smoke-required",
    "upgrade-rollback-drill-required",
    "auth-network-configuration-proof-required",
    "backup-restore-drill-required",
    "logging-policy-proof-required",
    "security-hardening-deployment-review-required",
]
ANALYST_QUICKSTART_LAB_GAP_ID = "#116"
ADMIN_DEPLOYMENT_GUIDE_GAP_ID = "#117"
SECURITY_HARDENING_REVIEW_GAP_ID = "#118"
MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID = "#119"
DEPENDENCY_VULNERABILITY_MONITORING_GAP_ID = "#120"
FUNCTIONAL_PACKAGING_BATCH_ID = "commercial-uplift-056-060"
FUNCTIONAL_OPERATIONS_BATCH_ID = "commercial-uplift-066-070"
