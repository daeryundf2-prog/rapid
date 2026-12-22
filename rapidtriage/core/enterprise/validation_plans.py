"""Report-grade validation plans per enterprise control."""

from __future__ import annotations

from collections.abc import Mapping

from .constants import (
    COLLABORATION_AUDIT_REPORT_GRADE_BLOCKERS,
    COLLABORATION_AUDIT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    COLLABORATION_AUDIT_TRAIL_GAP_ID,
    COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110,
    LICENSE_ACTIVATION_GAP_ID,
    LICENSE_REPORT_GRADE_BLOCKERS,
    LICENSE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    LICENSE_TRUSTED_DIFF_BLOCKER_107,
    LOCAL_ONLY_ENTERPRISE_GAP_ID,
    LOCAL_ONLY_REPORT_GRADE_BLOCKERS,
    LOCAL_ONLY_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106,
    MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
    MALICIOUS_SANDBOX_REPORT_GRADE_BLOCKERS,
    MALICIOUS_SANDBOX_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MALICIOUS_SANDBOX_TRUSTED_DIFF_BLOCKER_119,
    MULTI_USER_CASE_SERVER_GAP_ID,
    MULTI_USER_REPORT_GRADE_BLOCKERS,
    MULTI_USER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MULTI_USER_TRUSTED_DIFF_BLOCKER_109,
    RBAC_GAP_ID,
    RBAC_REPORT_GRADE_BLOCKERS,
    RBAC_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    RBAC_TRUSTED_DIFF_BLOCKER_108,
    SECURITY_HARDENING_REPORT_GRADE_BLOCKERS,
    SECURITY_HARDENING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    SECURITY_HARDENING_REVIEW_GAP_ID,
    SECURITY_HARDENING_TRUSTED_DIFF_BLOCKER_118,
)
from .manifests import stable_enterprise_sha256


def build_license_activation_report_grade_validation_plan(
    *,
    license_activation: Mapping[str, object],
    license_record: Mapping[str, object],
    evidence_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    license_status = str(license_record.get("status") or license_activation.get("status") or "not-required")
    license_sha256 = str(license_record.get("sha256") or license_activation.get("license_sha256") or "")
    ready_slots = [
        {
            "slot_id": "enterprise-policy-license-json",
            "status": "ready",
            "evidence_ref": "rapidtriage enterprise-policy --json.license_activation",
            "evidence_hash": stable_enterprise_sha256("enterprise-policy command emits license activation policy JSON"),
        },
        {
            "slot_id": "license-evidence-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.license_activation.license_evidence_manifest_hash",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "offline-license-record",
            "status": "ready",
            "evidence_ref": "enterprise-policy.license_activation.status/license_sha256/license_size_bytes",
            "evidence_hash": stable_enterprise_sha256(
                {
                    "status": license_status,
                    "sha256_present": bool(license_sha256),
                    "size_bytes": int(license_activation.get("license_size_bytes") or 0),
                    "validation": license_activation.get("validation", ""),
                }
            ),
        },
        {
            "slot_id": "no-network-activation-boundary",
            "status": "ready",
            "evidence_ref": "enterprise-policy.license_activation.network_activation",
            "evidence_hash": stable_enterprise_sha256(bool(license_activation.get("network_activation"))),
        },
        {
            "slot_id": "no-evidence-touch-boundary",
            "status": "ready",
            "evidence_ref": "enterprise-policy.license_activation.evidence_touch",
            "evidence_hash": stable_enterprise_sha256(bool(license_activation.get("evidence_touch"))),
        },
        {
            "slot_id": "control-evidence-matrix",
            "status": "ready",
            "evidence_ref": "enterprise-policy.license_activation.control_evidence_matrix_hash",
            "evidence_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "trusted-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "enterprise-policy.license_activation.trusted_license_diff",
            "evidence_hash": stable_enterprise_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-license-authority-diff",
                "status": "blocking",
                "blocker": LICENSE_TRUSTED_DIFF_BLOCKER_107,
                "required_evidence": "trusted license authority review proving activation state, hash recording, and no evidence access",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "offline-activation-smoke",
            "offline-activation-smoke-required",
            "release-host smoke proving offline license validation records hash/size without network activation",
        ),
        (
            "license-evidence-touch-audit",
            "license-evidence-touch-audit-required",
            "audit log or harness proving license checks never read evidence content paths",
        ),
        (
            "paid-flow-decision-signoff",
            "paid-flow-decision-signoff-required",
            "operator signoff that paid activation is disabled, optional, or separately implemented before commercial claims",
        ),
        (
            "release-host-license-policy-smoke",
            "release-host-license-policy-smoke-required",
            "enterprise-policy license JSON produced from the actual release package and host",
        ),
        (
            "independent-license-authority-review",
            "independent-license-authority-review-required",
            "independent reviewer/lab confirmation of license authority behavior and limitations",
        ),
        (
            "license-key-custody-review",
            "license-key-custody-review-required",
            "key custody/signing procedure review if paid or signed license activation is enabled",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": LICENSE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 107,
        "commercial_gap_ids": [LICENSE_ACTIVATION_GAP_ID],
        "commercial_claim_allowed": False,
        "license_required": bool(license_activation.get("required")),
        "activation_mode": license_activation.get("mode", ""),
        "license_status": license_status,
        "license_sha256_present": bool(license_sha256),
        "license_size_bytes": int(license_activation.get("license_size_bytes") or 0),
        "validation": license_activation.get("validation", ""),
        "network_activation": bool(license_activation.get("network_activation")),
        "evidence_touch": bool(license_activation.get("evidence_touch")),
        "license_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "control_evidence_matrix_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(LICENSE_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": "Offline license handling is implemented and usable; commercial activation claims require release-host smoke, authority review, evidence-touch audit, and key-custody evidence.",
    }
    plan["validation_plan_hash"] = stable_enterprise_sha256(plan)
    return plan


def build_rbac_report_grade_validation_plan(
    *,
    rbac: Mapping[str, object],
    evidence_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    active_permissions = rbac.get("active_permissions") if isinstance(rbac.get("active_permissions"), list) else []
    permission_matrix = rbac.get("permission_matrix") if isinstance(rbac.get("permission_matrix"), list) else []
    export_controls = rbac.get("export_controls") if isinstance(rbac.get("export_controls"), Mapping) else {}
    ready_slots = [
        {
            "slot_id": "enterprise-policy-rbac-json",
            "status": "ready",
            "evidence_ref": "rapidtriage enterprise-policy --json.rbac",
            "evidence_hash": stable_enterprise_sha256("enterprise-policy command emits RBAC policy JSON"),
        },
        {
            "slot_id": "rbac-evidence-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.rbac.rbac_evidence_manifest_hash",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "role-permission-matrix",
            "status": "ready",
            "evidence_ref": "enterprise-policy.rbac.permission_matrix",
            "evidence_hash": stable_enterprise_sha256(permission_matrix),
        },
        {
            "slot_id": "active-role-permissions",
            "status": "ready",
            "evidence_ref": "enterprise-policy.rbac.active_role/active_permissions",
            "evidence_hash": stable_enterprise_sha256(
                {
                    "active_role": rbac.get("active_role", ""),
                    "active_role_supported": bool(rbac.get("active_role_supported")),
                    "active_permissions": active_permissions,
                }
            ),
        },
        {
            "slot_id": "export-control-policy",
            "status": "ready",
            "evidence_ref": "enterprise-policy.rbac.export_controls",
            "evidence_hash": stable_enterprise_sha256(export_controls),
        },
        {
            "slot_id": "control-evidence-matrix",
            "status": "ready",
            "evidence_ref": "enterprise-policy.rbac.control_evidence_matrix_hash",
            "evidence_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "trusted-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "enterprise-policy.rbac.trusted_rbac_diff",
            "evidence_hash": stable_enterprise_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-rbac-enforcement-diff",
                "status": "blocking",
                "blocker": RBAC_TRUSTED_DIFF_BLOCKER_108,
                "required_evidence": "trusted RBAC enforcement test comparing role, permission, matrix, and export-control behavior",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "per-action-rbac-enforcement-test",
            "per-action-rbac-enforcement-test-required",
            "server/API test proving run, review, export, configure, and backup actions enforce permissions",
        ),
        (
            "export-control-enforcement-test",
            "export-control-enforcement-test-required",
            "viewer/analyst/admin export-control smoke proving evidence metadata and report export boundaries",
        ),
        (
            "role-matrix-signoff",
            "role-matrix-signoff-required",
            "operator signoff for supported roles, permissions, and commercial deployment defaults",
        ),
        (
            "multi-user-identity-binding",
            "multi-user-identity-binding-required",
            "identity-provider or authenticated user binding evidence before multi-user RBAC claims",
        ),
        (
            "release-host-rbac-smoke",
            "release-host-rbac-smoke-required",
            "enterprise-policy RBAC JSON and permission smoke produced from the actual release package",
        ),
        (
            "independent-rbac-review",
            "independent-rbac-review-required",
            "independent reviewer/lab confirmation of per-action RBAC enforcement and export controls",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": RBAC_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 108,
        "commercial_gap_ids": [RBAC_GAP_ID],
        "commercial_claim_allowed": False,
        "active_role": rbac.get("active_role", ""),
        "active_role_supported": bool(rbac.get("active_role_supported")),
        "active_permission_count": len(active_permissions),
        "permission_matrix_row_count": len(permission_matrix),
        "export_control_count": len(export_controls),
        "enforcement_scope": rbac.get("enforcement_scope", ""),
        "rbac_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "control_evidence_matrix_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(RBAC_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": "Local role policy is implemented and usable; commercial RBAC claims require per-action enforcement, identity binding, export-control, and independent review evidence.",
    }
    plan["validation_plan_hash"] = stable_enterprise_sha256(plan)
    return plan


def build_multi_user_report_grade_validation_plan(
    *,
    multi_user: Mapping[str, object],
    evidence_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    guardrails = multi_user.get("guardrails") if isinstance(multi_user.get("guardrails"), list) else []
    required_before_enablement = (
        multi_user.get("required_before_enablement")
        if isinstance(multi_user.get("required_before_enablement"), list)
        else []
    )
    ready_slots = [
        {
            "slot_id": "enterprise-policy-multi-user-json",
            "status": "ready",
            "evidence_ref": "rapidtriage enterprise-policy --json.multi_user_case_server",
            "evidence_hash": stable_enterprise_sha256("enterprise-policy command emits multi-user guardrail JSON"),
        },
        {
            "slot_id": "multi-user-evidence-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.multi_user_case_server.multi_user_evidence_manifest_hash",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "disabled-state-guardrail",
            "status": "ready",
            "evidence_ref": "enterprise-policy.multi_user_case_server.enabled/status",
            "evidence_hash": stable_enterprise_sha256(
                {
                    "enabled": bool(multi_user.get("enabled")),
                    "status": multi_user.get("status", ""),
                    "reason": multi_user.get("reason", ""),
                }
            ),
        },
        {
            "slot_id": "network-and-use-guardrails",
            "status": "ready",
            "evidence_ref": "enterprise-policy.multi_user_case_server.guardrails",
            "evidence_hash": stable_enterprise_sha256(guardrails),
        },
        {
            "slot_id": "enablement-checklist",
            "status": "ready",
            "evidence_ref": "enterprise-policy.multi_user_case_server.required_before_enablement",
            "evidence_hash": stable_enterprise_sha256(required_before_enablement),
        },
        {
            "slot_id": "control-evidence-matrix",
            "status": "ready",
            "evidence_ref": "enterprise-policy.multi_user_case_server.control_evidence_matrix_hash",
            "evidence_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "trusted-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "enterprise-policy.multi_user_case_server.trusted_multi_user_diff",
            "evidence_hash": stable_enterprise_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-multi-user-server-review-diff",
                "status": "blocking",
                "blocker": MULTI_USER_TRUSTED_DIFF_BLOCKER_109,
                "required_evidence": "trusted architecture/security review comparing enabled state, guardrails, and enablement checklist",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "multi-user-server-implementation",
            "multi-user-server-implementation-required",
            "actual shared case server with authentication, authorization, search scalability, and database migrations",
        ),
        (
            "identity-provider-smoke",
            "identity-provider-smoke-required",
            "identity provider integration and authenticated session smoke evidence",
        ),
        (
            "case-locking-conflict-test",
            "case-locking-conflict-test-required",
            "case locking, conflict resolution, and concurrent reviewer workflow test log",
        ),
        (
            "concurrency-migration-test",
            "concurrency-migration-test-required",
            "database migration/concurrency regression suite for multi-user case access",
        ),
        (
            "security-architecture-review",
            "security-architecture-review-required",
            "independent security architecture review before enabling shared case server claims",
        ),
        (
            "release-host-multi-user-smoke",
            "release-host-multi-user-smoke-required",
            "multi-user enablement/disabled-state smoke produced from the actual release package",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": MULTI_USER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 109,
        "commercial_gap_ids": [MULTI_USER_CASE_SERVER_GAP_ID],
        "commercial_claim_allowed": False,
        "enabled": bool(multi_user.get("enabled")),
        "status": multi_user.get("status", ""),
        "guardrail_count": len(guardrails),
        "required_before_enablement_count": len(required_before_enablement),
        "multi_user_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "control_evidence_matrix_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(MULTI_USER_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": "Multi-user server remains intentionally disabled; commercial shared-case claims require implementation, identity, locking, concurrency, and independent security evidence.",
    }
    plan["validation_plan_hash"] = stable_enterprise_sha256(plan)
    return plan


def build_collaboration_audit_report_grade_validation_plan(
    *,
    collaboration_audit: Mapping[str, object],
    evidence_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    recorded_fields = (
        collaboration_audit.get("recorded_fields")
        if isinstance(collaboration_audit.get("recorded_fields"), list)
        else []
    )
    ready_slots = [
        {
            "slot_id": "enterprise-policy-collaboration-audit-json",
            "status": "ready",
            "evidence_ref": "rapidtriage enterprise-policy --json.collaboration_audit_trail",
            "evidence_hash": stable_enterprise_sha256("enterprise-policy command emits collaboration audit JSON"),
        },
        {
            "slot_id": "collaboration-audit-evidence-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.collaboration_audit_trail.collaboration_audit_evidence_manifest_hash",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "audit-scope-and-fields",
            "status": "ready",
            "evidence_ref": "enterprise-policy.collaboration_audit_trail.scope/recorded_fields",
            "evidence_hash": stable_enterprise_sha256(
                {"scope": collaboration_audit.get("scope", ""), "recorded_fields": recorded_fields}
            ),
        },
        {
            "slot_id": "tamper-evidence-linkage",
            "status": "ready",
            "evidence_ref": "enterprise-policy.collaboration_audit_trail.tamper_evidence",
            "evidence_hash": stable_enterprise_sha256(collaboration_audit.get("tamper_evidence", "")),
        },
        {
            "slot_id": "identity-model-caveat",
            "status": "ready",
            "evidence_ref": "enterprise-policy.collaboration_audit_trail.identity_model",
            "evidence_hash": stable_enterprise_sha256(collaboration_audit.get("identity_model", "")),
        },
        {
            "slot_id": "control-evidence-matrix",
            "status": "ready",
            "evidence_ref": "enterprise-policy.collaboration_audit_trail.control_evidence_matrix_hash",
            "evidence_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "trusted-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "enterprise-policy.collaboration_audit_trail.trusted_collaboration_audit_diff",
            "evidence_hash": stable_enterprise_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-collaboration-audit-diff",
                "status": "blocking",
                "blocker": COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110,
                "required_evidence": "trusted collaboration audit review comparing scope, fields, tamper-evidence, and identity model",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "append-only-audit-enforcement",
            "append-only-audit-enforcement-required",
            "database or storage enforcement proof that audit events cannot be silently updated or deleted",
        ),
        (
            "identity-attribution-review",
            "identity-attribution-review-required",
            "review proving each collaborative audit event is bound to an authenticated user identity",
        ),
        (
            "collaboration-conflict-test",
            "collaboration-conflict-test-required",
            "collaboration conflict handling test for simultaneous review/export activity",
        ),
        (
            "multi-user-conflict-handling",
            "multi-user-conflict-handling-required",
            "multi-user conflict resolution evidence before claiming shared reviewer audit completeness",
        ),
        (
            "release-host-collaboration-audit-smoke",
            "release-host-collaboration-audit-smoke-required",
            "collaboration audit export/hash-chain smoke produced from the actual release package",
        ),
        (
            "independent-collaboration-audit-review",
            "independent-collaboration-audit-review-required",
            "independent reviewer/lab confirmation of append-only audit behavior and conflict handling",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": COLLABORATION_AUDIT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 110,
        "commercial_gap_ids": [COLLABORATION_AUDIT_TRAIL_GAP_ID],
        "commercial_claim_allowed": False,
        "status": collaboration_audit.get("status", ""),
        "recorded_field_count": len(recorded_fields),
        "identity_model": collaboration_audit.get("identity_model", ""),
        "multi_user_conflict_handling": collaboration_audit.get("multi_user_conflict_handling", ""),
        "collaboration_audit_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "control_evidence_matrix_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(COLLABORATION_AUDIT_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": "Local Case DB audit/export hash-chain scope is usable; commercial collaboration audit claims require append-only enforcement, identity attribution, conflict handling, and independent review evidence.",
    }
    plan["validation_plan_hash"] = stable_enterprise_sha256(plan)
    return plan


def build_local_only_report_grade_validation_plan(
    *,
    telemetry: Mapping[str, object],
    network: Mapping[str, object],
    deployment_manifest: Mapping[str, object],
    evidence_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    ready_slots = [
        {
            "slot_id": "enterprise-policy-json",
            "status": "ready",
            "evidence_ref": "rapidtriage enterprise-policy --json",
            "evidence_hash": stable_enterprise_sha256("enterprise-policy command emits local-only policy JSON"),
        },
        {
            "slot_id": "local-only-evidence-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.telemetry.local_only_evidence_manifest_hash",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "local-only-deployment-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.telemetry.local_only_deployment_manifest_hash",
            "evidence_hash": str(deployment_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "upload-surface-inventory",
            "status": "ready",
            "evidence_ref": "enterprise-policy.telemetry.local_only_deployment_manifest.upload_surfaces",
            "evidence_hash": stable_enterprise_sha256(deployment_manifest.get("upload_surfaces") or []),
        },
        {
            "slot_id": "network-boundary",
            "status": "ready",
            "evidence_ref": "enterprise-policy.network",
            "evidence_hash": stable_enterprise_sha256(
                {
                    "default_bind": network.get("default_bind", ""),
                    "remote_requires_auth_token": network.get("remote_requires_auth_token", False),
                    "known_outbound_endpoint_count": deployment_manifest.get("known_outbound_endpoint_count", 0),
                }
            ),
        },
        {
            "slot_id": "control-evidence-matrix",
            "status": "ready",
            "evidence_ref": "enterprise-policy.telemetry.control_evidence_matrix_hash",
            "evidence_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "trusted-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "enterprise-policy.telemetry.trusted_local_only_diff",
            "evidence_hash": stable_enterprise_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-local-only-deployment-policy-diff",
                "status": "blocking",
                "blocker": LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106,
                "required_evidence": "trusted local-only policy diff proving policy fields and manifest hashes are unchanged",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "network-egress-smoke",
            "network-egress-smoke-required",
            "packet/log capture proving no telemetry, evidence, or crash upload endpoints are contacted",
        ),
        (
            "remote-bind-auth-smoke",
            "remote-bind-auth-smoke-required",
            "release-host remote bind smoke proving non-local API exposure requires RAPIDTRIAGE_AUTH_TOKEN",
        ),
        (
            "deployment-policy-signoff",
            "deployment-policy-signoff-required",
            "operator enterprise deployment policy signoff for local-only operation",
        ),
        (
            "release-host-local-only-smoke",
            "release-host-local-only-smoke-required",
            "enterprise-policy JSON and no-egress smoke produced from the actual release host/package",
        ),
        (
            "independent-network-egress-review",
            "independent-network-egress-review-required",
            "independent reviewer/lab network-egress review for the release artifact set",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": LOCAL_ONLY_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 106,
        "commercial_gap_ids": [LOCAL_ONLY_ENTERPRISE_GAP_ID],
        "commercial_claim_allowed": False,
        "policy_default": telemetry.get("default", ""),
        "telemetry_enabled": bool(telemetry.get("enabled")),
        "evidence_uploads_enabled": bool(telemetry.get("evidence_uploads")),
        "crash_uploads_enabled": bool(telemetry.get("crash_uploads")),
        "default_bind": network.get("default_bind", ""),
        "known_outbound_endpoint_count": deployment_manifest.get("known_outbound_endpoint_count", 0),
        "local_only_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "local_only_deployment_manifest_hash": str(deployment_manifest.get("manifest_hash") or ""),
        "control_evidence_matrix_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(LOCAL_ONLY_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": "Local-only policy is implemented and usable; commercial local-only enterprise claims require release-host no-egress, remote-auth, and independent deployment evidence.",
    }
    plan["validation_plan_hash"] = stable_enterprise_sha256(plan)
    return plan


def build_security_hardening_report_grade_validation_plan(
    *,
    security_hardening: Mapping[str, object],
    evidence_manifest: Mapping[str, object],
    baseline_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    controls = baseline_manifest.get("controls") if isinstance(baseline_manifest.get("controls"), list) else []
    ready_slots = [
        {
            "slot_id": "enterprise-policy-security-hardening-json",
            "status": "ready",
            "evidence_ref": "rapidtriage enterprise-policy --json.security_hardening",
            "evidence_hash": stable_enterprise_sha256("enterprise-policy command emits security hardening JSON"),
        },
        {
            "slot_id": "security-hardening-evidence-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.security_hardening.security_hardening_evidence_manifest_hash",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "security-hardening-control-evidence-matrix",
            "status": "ready",
            "evidence_ref": "enterprise-policy.security_hardening.control_evidence_matrix_hash",
            "evidence_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "security-hardening-baseline-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.security_hardening.security_hardening_baseline_manifest_hash",
            "evidence_hash": str(baseline_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "security-hardening-control-inventory",
            "status": "ready",
            "evidence_ref": "enterprise-policy.security_hardening.security_hardening_baseline_manifest.controls",
            "evidence_hash": stable_enterprise_sha256(controls),
        },
        {
            "slot_id": "independent-appsec-review-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "enterprise-policy.security_hardening.security_hardening_evidence_slots.independent_appsec_review",
            "evidence_hash": stable_enterprise_sha256(
                evidence_manifest.get("security_hardening_evidence_slots", {}).get("independent_appsec_review", {})
                if isinstance(evidence_manifest.get("security_hardening_evidence_slots"), Mapping)
                else {}
            ),
        },
        {
            "slot_id": "threat-model-review-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "enterprise-policy.security_hardening.security_hardening_evidence_slots.threat_model_review",
            "evidence_hash": stable_enterprise_sha256(
                evidence_manifest.get("security_hardening_evidence_slots", {}).get("threat_model_review", {})
                if isinstance(evidence_manifest.get("security_hardening_evidence_slots"), Mapping)
                else {}
            ),
        },
        {
            "slot_id": "trusted-security-hardening-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "enterprise-policy.security_hardening.trusted_security_hardening_diff",
            "evidence_hash": stable_enterprise_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-security-hardening-review-diff",
                "status": "blocking",
                "blocker": SECURITY_HARDENING_TRUSTED_DIFF_BLOCKER_118,
                "required_evidence": "trusted independent AppSec review diff proving hardening policy fields and evidence hashes are unchanged",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "independent-appsec-review",
            "independent-appsec-review-required",
            "independent AppSec review covering auth, path handling, export rendering, crash redaction, and parser safety",
        ),
        (
            "threat-model-review",
            "threat-model-review-required",
            "threat model and abuse-path review for local/remote deployment and hostile evidence handling",
        ),
        (
            "path-traversal-test",
            "path-traversal-test-required",
            "path/archive traversal fixture suite for preview, export, and archive handling paths",
        ),
        (
            "auth-network-hardening-review",
            "auth-network-hardening-review-required",
            "remote bind/auth-token review or smoke log proving unsafe network exposure remains blocked",
        ),
        (
            "export-rendering-safety-test",
            "export-rendering-safety-test-required",
            "HTML/script injection regression suite for report and viewer rendering",
        ),
        (
            "crash-redaction-review",
            "crash-redaction-review-required",
            "crash export/redaction review proving sensitive context is removed before operator sharing",
        ),
        (
            "parser-safety-review",
            "parser-safety-review-required",
            "parser crash isolation and hostile-evidence review, including OS sandbox limitation signoff",
        ),
        (
            "release-host-hardening-smoke",
            "release-host-hardening-smoke-required",
            "release-host smoke proving security-hardening policy, manifests, and blockers are packaged and visible",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": SECURITY_HARDENING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 118,
        "commercial_gap_ids": [SECURITY_HARDENING_REVIEW_GAP_ID],
        "commercial_claim_allowed": False,
        "status": security_hardening.get("status", ""),
        "preview_sandboxing": security_hardening.get("preview_sandboxing", ""),
        "parser_sandboxing": security_hardening.get("parser_sandboxing", ""),
        "independent_review_required": bool(security_hardening.get("independent_review_required")),
        "security_hardening_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "control_evidence_matrix_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        "security_hardening_baseline_manifest_hash": str(baseline_manifest.get("manifest_hash") or ""),
        "baseline_control_count": len(controls),
        "security_control_inventory_hash": stable_enterprise_sha256(controls),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(SECURITY_HARDENING_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": "Security hardening baseline is implemented and reportable as an internal readiness boundary; commercial hardening claims require independent AppSec, threat-model, path/auth/export/crash/parser, and release-host evidence.",
    }
    plan["validation_plan_hash"] = stable_enterprise_sha256(plan)
    return plan


def build_malicious_evidence_sandbox_report_grade_validation_plan(
    *,
    security_hardening: Mapping[str, object],
    evidence_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    sandbox_slots = (
        evidence_manifest.get("malicious_sandbox_evidence_slots")
        if isinstance(evidence_manifest.get("malicious_sandbox_evidence_slots"), Mapping)
        else {}
    )
    ready_slots = [
        {
            "slot_id": "enterprise-policy-malicious-sandbox-json",
            "status": "ready",
            "evidence_ref": "rapidtriage enterprise-policy --json.security_hardening",
            "evidence_hash": stable_enterprise_sha256(
                "enterprise-policy command emits malicious evidence sandbox policy JSON"
            ),
        },
        {
            "slot_id": "malicious-sandbox-evidence-manifest",
            "status": "ready",
            "evidence_ref": "enterprise-policy.security_hardening.malicious_sandbox_evidence_manifest_hash",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "malicious-sandbox-control-evidence-matrix",
            "status": "ready",
            "evidence_ref": "enterprise-policy.security_hardening.control_evidence_matrix_hash",
            "evidence_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "preview-sandbox-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "enterprise-policy.security_hardening.preview_sandboxing",
            "evidence_hash": stable_enterprise_sha256(security_hardening.get("preview_sandboxing", "")),
        },
        {
            "slot_id": "parser-sandbox-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "enterprise-policy.security_hardening.parser_sandboxing",
            "evidence_hash": stable_enterprise_sha256(security_hardening.get("parser_sandboxing", "")),
        },
        {
            "slot_id": "malicious-corpus-validation-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "enterprise-policy.security_hardening.malicious_sandbox_evidence_slots.malicious_corpus_validation",
            "evidence_hash": stable_enterprise_sha256(sandbox_slots.get("malicious_corpus_validation", {})),
        },
        {
            "slot_id": "os-sandbox-proof-boundary",
            "status": "ready-with-blocker",
            "evidence_ref": "enterprise-policy.security_hardening.malicious_sandbox_evidence_slots.os_sandbox_proof",
            "evidence_hash": stable_enterprise_sha256(sandbox_slots.get("os_sandbox_proof", {})),
        },
        {
            "slot_id": "trusted-malicious-sandbox-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": "enterprise-policy.security_hardening.trusted_malicious_sandbox_diff",
            "evidence_hash": stable_enterprise_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-malicious-evidence-sandbox-diff",
                "status": "blocking",
                "blocker": MALICIOUS_SANDBOX_TRUSTED_DIFF_BLOCKER_119,
                "required_evidence": "trusted malicious-evidence sandbox corpus diff proving sandbox policy fields and evidence hashes are unchanged",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "os-level-parser-sandbox",
            "os-level-parser-sandbox-required",
            "OS-level parser/preview sandbox proof for the release package and supported platforms",
        ),
        (
            "malicious-corpus-validation",
            "malicious-corpus-validation-required",
            "hostile evidence corpus/fuzz validation proving previews and parsers fail closed",
        ),
        (
            "active-content-renderer-test",
            "active-content-renderer-test-required",
            "renderer test proving active content is blocked in previews, reports, and exports",
        ),
        (
            "parser-crash-isolation-test",
            "parser-crash-isolation-test-required",
            "parser crash isolation test proving one hostile artifact cannot terminate the case job",
        ),
        (
            "preview-sandbox-escape-test",
            "preview-sandbox-escape-test-required",
            "sandbox escape regression suite covering archive, media, HTML, PDF, and document preview paths",
        ),
        (
            "quarantine-workflow-test",
            "quarantine-workflow-test-required",
            "quarantine workflow proof for artifacts that trigger parser crashes or active-content warnings",
        ),
        (
            "release-host-malicious-sandbox-smoke",
            "release-host-malicious-sandbox-smoke-required",
            "release-host smoke proving malicious-sandbox policy, manifests, and blockers are packaged and visible",
        ),
        (
            "independent-malicious-evidence-review",
            "independent-malicious-evidence-review-required",
            "independent reviewer/lab signoff for hostile evidence handling and OS sandbox limits",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": MALICIOUS_SANDBOX_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 119,
        "commercial_gap_ids": [MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID],
        "commercial_claim_allowed": False,
        "preview_sandboxing": security_hardening.get("preview_sandboxing", ""),
        "parser_sandboxing": security_hardening.get("parser_sandboxing", ""),
        "malicious_sandbox_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "control_evidence_matrix_hash": str(evidence_manifest.get("control_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(MALICIOUS_SANDBOX_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": "Preview and parser sandbox policy is internally visible; commercial hostile-evidence claims require OS sandbox proof, malicious corpus/fuzz validation, renderer escape tests, quarantine workflow proof, and independent review.",
    }
    plan["validation_plan_hash"] = stable_enterprise_sha256(plan)
    return plan
