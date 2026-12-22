"""The enterprise policy payload."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from pathlib import Path

from ..user_tokens import TOKENS_FILE_ENV
from .accuracy_gates import (
    collaboration_audit_core_accuracy_gates,
    crash_reporting_policy_core_accuracy_gates,
    license_activation_core_accuracy_gates,
    malicious_evidence_sandbox_core_accuracy_gates,
    multi_user_case_server_core_accuracy_gates,
    rbac_core_accuracy_gates,
    security_hardening_core_accuracy_gates,
    telemetry_core_accuracy_gates,
)
from .constants import (
    COLLABORATION_AUDIT_TRAIL_GAP_ID,
    COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110,
    CRASH_REPORTING_GAP_ID,
    FUNCTIONAL_OPS_BATCH_ID,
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
)
from .manifests import (
    attach_enterprise_control_manifest,
    build_local_only_deployment_manifest,
    build_security_hardening_baseline_manifest,
)
from .trusted_diff import (
    missing_enterprise_trusted_diff,
    missing_security_operations_trusted_diff,
)
from .validation_plans import (
    build_collaboration_audit_report_grade_validation_plan,
    build_license_activation_report_grade_validation_plan,
    build_local_only_report_grade_validation_plan,
    build_malicious_evidence_sandbox_report_grade_validation_plan,
    build_multi_user_report_grade_validation_plan,
    build_rbac_report_grade_validation_plan,
    build_security_hardening_report_grade_validation_plan,
)


def build_enterprise_policy() -> dict[str, object]:
    auth_required = bool(os.environ.get("RAPIDTRIAGE_AUTH_TOKEN") or os.environ.get(TOKENS_FILE_ENV))
    configured_role = os.environ.get("RAPIDTRIAGE_USER_ROLE") or "local-analyst"
    license_file = os.environ.get("RAPIDTRIAGE_LICENSE_FILE") or ""
    license_record = build_license_record(license_file)
    roles = {
        "local-analyst": ["read_case", "run_scan", "review", "export_report", "export_evidence_metadata"],
        "viewer": ["read_case", "export_report"],
        "admin": ["read_case", "run_scan", "review", "export_report", "export_evidence_metadata", "configure", "backup_restore"],
    }
    active_permissions = roles.get(configured_role, roles["local-analyst"])
    policy = {
        "command": "enterprise-policy",
        "policy_version": "enterprise-policy-v2",
        "commercial_gap_ids": [
            CRASH_REPORTING_GAP_ID,
            LOCAL_ONLY_ENTERPRISE_GAP_ID,
            LICENSE_ACTIVATION_GAP_ID,
            RBAC_GAP_ID,
            MULTI_USER_CASE_SERVER_GAP_ID,
            COLLABORATION_AUDIT_TRAIL_GAP_ID,
            SECURITY_HARDENING_REVIEW_GAP_ID,
            MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
        ],
        "telemetry": {
            "commercial_gap_ids": [LOCAL_ONLY_ENTERPRISE_GAP_ID],
            "core_accuracy_gates": telemetry_core_accuracy_gates(trusted_diff=missing_enterprise_trusted_diff(106)),
            "functional_priority_profile": local_only_enterprise_functional_profile(auth_required=auth_required),
            "enabled": False,
            "default": "local-only",
            "evidence_uploads": False,
            "crash_uploads": False,
            "trusted_local_only_diff": missing_enterprise_trusted_diff(106),
            "blockers": [LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106],
        },
        "crash_reporting": {
            "commercial_gap_ids": [CRASH_REPORTING_GAP_ID],
            "core_accuracy_gates": crash_reporting_policy_core_accuracy_gates(),
            "status": "local-redacted-files-only",
            "uploads_enabled": False,
            "operator_upload_required": True,
        },
        "network": {
            "commercial_gap_ids": [LOCAL_ONLY_ENTERPRISE_GAP_ID, SECURITY_HARDENING_REVIEW_GAP_ID],
            "default_bind": "127.0.0.1",
            "remote_requires_auth_token": True,
            "auth_token_configured": auth_required,
            "trusted_local_only_diff": missing_enterprise_trusted_diff(106),
            "blockers": [LOCAL_ONLY_TRUSTED_DIFF_BLOCKER_106],
        },
        "license_activation": {
            "commercial_gap_ids": [LICENSE_ACTIVATION_GAP_ID],
            "core_accuracy_gates": license_activation_core_accuracy_gates(
                license_record,
                trusted_diff=missing_enterprise_trusted_diff(107),
            ),
            "required": False,
            "mode": "offline-not-enforced",
            "license_file": license_record.get("path", ""),
            "status": license_record.get("status", "not-required"),
            "license_sha256": license_record.get("sha256", ""),
            "license_size_bytes": license_record.get("size_bytes", 0),
            "validation": license_record.get("validation", "not-required"),
            "evidence_touch": False,
            "network_activation": False,
            "trusted_license_diff": missing_enterprise_trusted_diff(107),
            "blockers": [LICENSE_TRUSTED_DIFF_BLOCKER_107],
            "notes": [
                "No license check reads evidence content.",
                "Offline license files are operator-managed and not enforced by the local-first community build.",
            ],
        },
        "rbac": {
            "commercial_gap_ids": [RBAC_GAP_ID],
            "core_accuracy_gates": rbac_core_accuracy_gates(
                configured_role,
                active_permissions,
                trusted_diff=missing_enterprise_trusted_diff(108),
            ),
            "status": "single-user-local-policy-documented",
            "active_role": configured_role,
            "active_role_supported": configured_role in roles,
            "active_permissions": active_permissions,
            "roles": roles,
            "permission_matrix": build_permission_matrix(roles),
            "export_controls": {
                "viewer_can_export_evidence_metadata": False,
                "viewer_can_export_reports": True,
                "admin_required_for_backup_restore": True,
            },
            "enforcement_scope": "documented local policy; API token gates remote access, per-action RBAC enforcement remains future multi-user work",
            "trusted_rbac_diff": missing_enterprise_trusted_diff(108),
            "blockers": [RBAC_TRUSTED_DIFF_BLOCKER_108],
        },
        "multi_user_case_server": {
            "commercial_gap_ids": [MULTI_USER_CASE_SERVER_GAP_ID],
            "core_accuracy_gates": multi_user_case_server_core_accuracy_gates(
                trusted_diff=missing_enterprise_trusted_diff(109),
            ),
            "enabled": False,
            "status": "not-enabled",
            "reason": "RapidTriage remains local-first; shared case server requires auth, locking, migrations, and security review.",
            "guardrails": [
                "Do not expose the local web server to untrusted networks without RAPIDTRIAGE_AUTH_TOKEN.",
                "Do not claim shared review locking until database-level conflict handling exists.",
                "Use exported reviewer bundles for collaboration until a dedicated case server is built.",
            ],
            "required_before_enablement": [
                "identity provider integration",
                "per-action RBAC enforcement",
                "case locking/conflict resolution",
                "append-only audit storage",
                "database migration/concurrency tests",
                "independent security review",
            ],
            "trusted_multi_user_diff": missing_enterprise_trusted_diff(109),
            "blockers": [MULTI_USER_TRUSTED_DIFF_BLOCKER_109],
        },
        "collaboration_audit_trail": {
            "commercial_gap_ids": [COLLABORATION_AUDIT_TRAIL_GAP_ID],
            "core_accuracy_gates": collaboration_audit_core_accuracy_gates(
                trusted_diff=missing_enterprise_trusted_diff(110),
            ),
            "status": "case-db-audit-events-with-export-hash-chain",
            "scope": "review/search/import/export actions are recorded in Case DB audit_event rows when using Case DB workflows",
            "recorded_fields": ["actor", "action", "target_type", "target_id", "timestamp", "tool_name", "params_json", "result", "error"],
            "tamper_evidence": "Case DB report exports and reviewer bundles include export-time audit hash chains.",
            "identity_model": "single local actor or caller-supplied reviewer until multi-user identity is implemented",
            "multi_user_conflict_handling": "not-enabled",
            "trusted_collaboration_audit_diff": missing_enterprise_trusted_diff(110),
            "blockers": [COLLABORATION_AUDIT_TRUSTED_DIFF_BLOCKER_110],
        },
        "security_hardening": {
            "commercial_gap_ids": [SECURITY_HARDENING_REVIEW_GAP_ID, MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID],
            "core_accuracy_gates": [
                *security_hardening_core_accuracy_gates(trusted_diff=missing_security_operations_trusted_diff(118)),
                *malicious_evidence_sandbox_core_accuracy_gates(
                    trusted_diff=missing_security_operations_trusted_diff(119),
                ),
            ],
            "functional_priority_profile": security_hardening_functional_profile(),
            "status": "documented-local-baseline",
            "preview_sandboxing": "read-only bounded previews with active-content blocking metadata",
            "parser_sandboxing": "parser crash isolation exists; OS-level parser sandbox remains external hardening work",
            "independent_review_required": True,
            "trusted_security_hardening_diff": missing_security_operations_trusted_diff(118),
            "trusted_malicious_sandbox_diff": missing_security_operations_trusted_diff(119),
            "blockers": [SECURITY_HARDENING_TRUSTED_DIFF_BLOCKER_118, MALICIOUS_SANDBOX_TRUSTED_DIFF_BLOCKER_119],
        },
    }
    attach_enterprise_control_manifest(
        policy["telemetry"],
        item_number=106,
        profile_version="local-only-enterprise-evidence-manifest-v1",
        manifest_key="local_only_evidence_manifest",
        hash_key="local_only_evidence_manifest_hash",
        slots_key="local_only_evidence_slots",
        trusted_diff=policy["telemetry"]["trusted_local_only_diff"],
        evidence_slots={
            "network_egress_smoke": "Network egress smoke proving no telemetry/evidence/crash upload paths are active",
            "remote_bind_auth_smoke": "Remote bind smoke proving RAPIDTRIAGE_AUTH_TOKEN is required outside localhost",
            "enterprise_policy_review": "Trusted deployment policy review for local-only enterprise mode",
        },
    )
    policy["telemetry"]["core_accuracy_gates"] = telemetry_core_accuracy_gates(
        trusted_diff=policy["telemetry"]["trusted_local_only_diff"],
        evidence_manifest=policy["telemetry"]["local_only_evidence_manifest"],
    )
    policy["telemetry"]["local_only_deployment_manifest"] = build_local_only_deployment_manifest(policy)
    policy["telemetry"]["local_only_deployment_manifest_hash"] = policy["telemetry"][
        "local_only_deployment_manifest"
    ]["manifest_hash"]
    policy["telemetry"]["local_only_report_grade_validation_plan"] = build_local_only_report_grade_validation_plan(
        telemetry=policy["telemetry"],
        network=policy["network"],
        deployment_manifest=policy["telemetry"]["local_only_deployment_manifest"],
        evidence_manifest=policy["telemetry"]["local_only_evidence_manifest"],
        trusted_diff=policy["telemetry"]["trusted_local_only_diff"],
    )
    policy["telemetry"]["local_only_report_grade_validation_plan_hash"] = policy["telemetry"][
        "local_only_report_grade_validation_plan"
    ]["validation_plan_hash"]
    policy["telemetry"]["local_only_report_grade_ready_slot_count"] = policy["telemetry"][
        "local_only_report_grade_validation_plan"
    ]["ready_slot_count"]
    policy["telemetry"]["local_only_report_grade_blocking_slot_count"] = policy["telemetry"][
        "local_only_report_grade_validation_plan"
    ]["blocking_slot_count"]
    local_only_report_blockers = policy["telemetry"]["local_only_report_grade_validation_plan"]["blockers"]
    policy["telemetry"]["blockers"] = sorted({*policy["telemetry"].get("blockers", []), *local_only_report_blockers})
    policy["telemetry"]["functional_priority_profile"] = local_only_enterprise_functional_profile(
        auth_required=auth_required,
        deployment_manifest=policy["telemetry"]["local_only_deployment_manifest"],
        report_grade_validation_plan=policy["telemetry"]["local_only_report_grade_validation_plan"],
    )
    policy["telemetry"]["core_accuracy_gates"] = telemetry_core_accuracy_gates(
        trusted_diff=policy["telemetry"]["trusted_local_only_diff"],
        evidence_manifest=policy["telemetry"]["local_only_evidence_manifest"],
        deployment_manifest=policy["telemetry"]["local_only_deployment_manifest"],
        report_grade_validation_plan=policy["telemetry"]["local_only_report_grade_validation_plan"],
    )
    attach_enterprise_control_manifest(
        policy["license_activation"],
        item_number=107,
        profile_version="license-activation-evidence-manifest-v1",
        manifest_key="license_evidence_manifest",
        hash_key="license_evidence_manifest_hash",
        slots_key="license_evidence_slots",
        trusted_diff=policy["license_activation"]["trusted_license_diff"],
        evidence_slots={
            "license_authority_review": "Trusted license authority review if activation is enabled",
            "offline_activation_smoke": "Offline license activation smoke proving no evidence content is read",
            "paid_flow_review": "Optional paid activation flow review before commercial licensing claims",
        },
    )
    policy["license_activation"]["core_accuracy_gates"] = license_activation_core_accuracy_gates(
        license_record,
        trusted_diff=policy["license_activation"]["trusted_license_diff"],
        evidence_manifest=policy["license_activation"]["license_evidence_manifest"],
    )
    policy["license_activation"]["license_report_grade_validation_plan"] = (
        build_license_activation_report_grade_validation_plan(
            license_activation=policy["license_activation"],
            license_record=license_record,
            evidence_manifest=policy["license_activation"]["license_evidence_manifest"],
            trusted_diff=policy["license_activation"]["trusted_license_diff"],
        )
    )
    policy["license_activation"]["license_report_grade_validation_plan_hash"] = policy["license_activation"][
        "license_report_grade_validation_plan"
    ]["validation_plan_hash"]
    policy["license_activation"]["license_report_grade_ready_slot_count"] = policy["license_activation"][
        "license_report_grade_validation_plan"
    ]["ready_slot_count"]
    policy["license_activation"]["license_report_grade_blocking_slot_count"] = policy["license_activation"][
        "license_report_grade_validation_plan"
    ]["blocking_slot_count"]
    license_report_blockers = policy["license_activation"]["license_report_grade_validation_plan"]["blockers"]
    policy["license_activation"]["blockers"] = sorted(
        {*policy["license_activation"].get("blockers", []), *license_report_blockers}
    )
    policy["license_activation"]["core_accuracy_gates"] = license_activation_core_accuracy_gates(
        license_record,
        trusted_diff=policy["license_activation"]["trusted_license_diff"],
        evidence_manifest=policy["license_activation"]["license_evidence_manifest"],
        report_grade_validation_plan=policy["license_activation"]["license_report_grade_validation_plan"],
    )
    attach_enterprise_control_manifest(
        policy["rbac"],
        item_number=108,
        profile_version="rbac-enforcement-evidence-manifest-v1",
        manifest_key="rbac_evidence_manifest",
        hash_key="rbac_evidence_manifest_hash",
        slots_key="rbac_evidence_slots",
        trusted_diff=policy["rbac"]["trusted_rbac_diff"],
        evidence_slots={
            "per_action_enforcement_test": "Per-action RBAC enforcement test log for run, review, export, admin actions",
            "export_control_review": "Trusted export-control review for viewer/analyst/admin roles",
            "role_matrix_signoff": "Operator role matrix signoff before commercial RBAC claims",
        },
    )
    policy["rbac"]["core_accuracy_gates"] = rbac_core_accuracy_gates(
        configured_role,
        active_permissions,
        trusted_diff=policy["rbac"]["trusted_rbac_diff"],
        evidence_manifest=policy["rbac"]["rbac_evidence_manifest"],
    )
    policy["rbac"]["rbac_report_grade_validation_plan"] = build_rbac_report_grade_validation_plan(
        rbac=policy["rbac"],
        evidence_manifest=policy["rbac"]["rbac_evidence_manifest"],
        trusted_diff=policy["rbac"]["trusted_rbac_diff"],
    )
    policy["rbac"]["rbac_report_grade_validation_plan_hash"] = policy["rbac"][
        "rbac_report_grade_validation_plan"
    ]["validation_plan_hash"]
    policy["rbac"]["rbac_report_grade_ready_slot_count"] = policy["rbac"][
        "rbac_report_grade_validation_plan"
    ]["ready_slot_count"]
    policy["rbac"]["rbac_report_grade_blocking_slot_count"] = policy["rbac"][
        "rbac_report_grade_validation_plan"
    ]["blocking_slot_count"]
    rbac_report_blockers = policy["rbac"]["rbac_report_grade_validation_plan"]["blockers"]
    policy["rbac"]["blockers"] = sorted({*policy["rbac"].get("blockers", []), *rbac_report_blockers})
    policy["rbac"]["core_accuracy_gates"] = rbac_core_accuracy_gates(
        configured_role,
        active_permissions,
        trusted_diff=policy["rbac"]["trusted_rbac_diff"],
        evidence_manifest=policy["rbac"]["rbac_evidence_manifest"],
        report_grade_validation_plan=policy["rbac"]["rbac_report_grade_validation_plan"],
    )
    attach_enterprise_control_manifest(
        policy["multi_user_case_server"],
        item_number=109,
        profile_version="multi-user-server-evidence-manifest-v1",
        manifest_key="multi_user_evidence_manifest",
        hash_key="multi_user_evidence_manifest_hash",
        slots_key="multi_user_evidence_slots",
        trusted_diff=policy["multi_user_case_server"]["trusted_multi_user_diff"],
        evidence_slots={
            "architecture_security_review": "Independent multi-user architecture and security review",
            "locking_conflict_test": "Case locking/conflict/concurrency test log",
            "identity_provider_smoke": "Identity provider integration and auth session smoke log",
        },
    )
    policy["multi_user_case_server"]["core_accuracy_gates"] = multi_user_case_server_core_accuracy_gates(
        trusted_diff=policy["multi_user_case_server"]["trusted_multi_user_diff"],
        evidence_manifest=policy["multi_user_case_server"]["multi_user_evidence_manifest"],
    )
    policy["multi_user_case_server"]["multi_user_report_grade_validation_plan"] = (
        build_multi_user_report_grade_validation_plan(
            multi_user=policy["multi_user_case_server"],
            evidence_manifest=policy["multi_user_case_server"]["multi_user_evidence_manifest"],
            trusted_diff=policy["multi_user_case_server"]["trusted_multi_user_diff"],
        )
    )
    policy["multi_user_case_server"]["multi_user_report_grade_validation_plan_hash"] = policy[
        "multi_user_case_server"
    ]["multi_user_report_grade_validation_plan"]["validation_plan_hash"]
    policy["multi_user_case_server"]["multi_user_report_grade_ready_slot_count"] = policy[
        "multi_user_case_server"
    ]["multi_user_report_grade_validation_plan"]["ready_slot_count"]
    policy["multi_user_case_server"]["multi_user_report_grade_blocking_slot_count"] = policy[
        "multi_user_case_server"
    ]["multi_user_report_grade_validation_plan"]["blocking_slot_count"]
    multi_user_report_blockers = policy["multi_user_case_server"]["multi_user_report_grade_validation_plan"]["blockers"]
    policy["multi_user_case_server"]["blockers"] = sorted(
        {*policy["multi_user_case_server"].get("blockers", []), *multi_user_report_blockers}
    )
    policy["multi_user_case_server"]["core_accuracy_gates"] = multi_user_case_server_core_accuracy_gates(
        trusted_diff=policy["multi_user_case_server"]["trusted_multi_user_diff"],
        evidence_manifest=policy["multi_user_case_server"]["multi_user_evidence_manifest"],
        report_grade_validation_plan=policy["multi_user_case_server"]["multi_user_report_grade_validation_plan"],
    )
    attach_enterprise_control_manifest(
        policy["collaboration_audit_trail"],
        item_number=110,
        profile_version="collaboration-audit-evidence-manifest-v1",
        manifest_key="collaboration_audit_evidence_manifest",
        hash_key="collaboration_audit_evidence_manifest_hash",
        slots_key="collaboration_audit_evidence_slots",
        trusted_diff=policy["collaboration_audit_trail"]["trusted_collaboration_audit_diff"],
        evidence_slots={
            "audit_append_only_review": "Trusted append-only audit review and tamper-evidence verification",
            "identity_attribution_review": "Reviewer identity attribution and conflict-handling review",
            "collaboration_conflict_test": "Multi-user collaboration conflict test log",
        },
    )
    policy["collaboration_audit_trail"]["core_accuracy_gates"] = collaboration_audit_core_accuracy_gates(
        trusted_diff=policy["collaboration_audit_trail"]["trusted_collaboration_audit_diff"],
        evidence_manifest=policy["collaboration_audit_trail"]["collaboration_audit_evidence_manifest"],
    )
    policy["collaboration_audit_trail"]["collaboration_audit_report_grade_validation_plan"] = (
        build_collaboration_audit_report_grade_validation_plan(
            collaboration_audit=policy["collaboration_audit_trail"],
            evidence_manifest=policy["collaboration_audit_trail"]["collaboration_audit_evidence_manifest"],
            trusted_diff=policy["collaboration_audit_trail"]["trusted_collaboration_audit_diff"],
        )
    )
    policy["collaboration_audit_trail"]["collaboration_audit_report_grade_validation_plan_hash"] = policy[
        "collaboration_audit_trail"
    ]["collaboration_audit_report_grade_validation_plan"]["validation_plan_hash"]
    policy["collaboration_audit_trail"]["collaboration_audit_report_grade_ready_slot_count"] = policy[
        "collaboration_audit_trail"
    ]["collaboration_audit_report_grade_validation_plan"]["ready_slot_count"]
    policy["collaboration_audit_trail"]["collaboration_audit_report_grade_blocking_slot_count"] = policy[
        "collaboration_audit_trail"
    ]["collaboration_audit_report_grade_validation_plan"]["blocking_slot_count"]
    collaboration_report_blockers = policy["collaboration_audit_trail"][
        "collaboration_audit_report_grade_validation_plan"
    ]["blockers"]
    policy["collaboration_audit_trail"]["blockers"] = sorted(
        {*policy["collaboration_audit_trail"].get("blockers", []), *collaboration_report_blockers}
    )
    policy["collaboration_audit_trail"]["core_accuracy_gates"] = collaboration_audit_core_accuracy_gates(
        trusted_diff=policy["collaboration_audit_trail"]["trusted_collaboration_audit_diff"],
        evidence_manifest=policy["collaboration_audit_trail"]["collaboration_audit_evidence_manifest"],
        report_grade_validation_plan=policy["collaboration_audit_trail"][
            "collaboration_audit_report_grade_validation_plan"
        ],
    )
    attach_enterprise_control_manifest(
        policy["security_hardening"],
        item_number=118,
        profile_version="security-hardening-evidence-manifest-v1",
        manifest_key="security_hardening_evidence_manifest",
        hash_key="security_hardening_evidence_manifest_hash",
        slots_key="security_hardening_evidence_slots",
        trusted_diff=policy["security_hardening"]["trusted_security_hardening_diff"],
        evidence_slots={
            "independent_appsec_review": "Independent AppSec review covering auth, paths, export rendering, crash redaction, and parser safety",
            "threat_model_review": "Threat model and abuse-path review for local and remote deployment",
        },
    )
    policy["security_hardening"]["security_hardening_baseline_manifest"] = build_security_hardening_baseline_manifest(
        policy["security_hardening"],
    )
    policy["security_hardening"]["security_hardening_baseline_manifest_hash"] = policy["security_hardening"][
        "security_hardening_baseline_manifest"
    ]["manifest_hash"]
    policy["security_hardening"]["security_hardening_report_grade_validation_plan"] = (
        build_security_hardening_report_grade_validation_plan(
            security_hardening=policy["security_hardening"],
            evidence_manifest=policy["security_hardening"]["security_hardening_evidence_manifest"],
            baseline_manifest=policy["security_hardening"]["security_hardening_baseline_manifest"],
            trusted_diff=policy["security_hardening"]["trusted_security_hardening_diff"],
        )
    )
    policy["security_hardening"]["security_hardening_report_grade_validation_plan_hash"] = policy[
        "security_hardening"
    ]["security_hardening_report_grade_validation_plan"]["validation_plan_hash"]
    policy["security_hardening"]["security_hardening_report_grade_ready_slot_count"] = policy["security_hardening"][
        "security_hardening_report_grade_validation_plan"
    ]["ready_slot_count"]
    policy["security_hardening"]["security_hardening_report_grade_blocking_slot_count"] = policy["security_hardening"][
        "security_hardening_report_grade_validation_plan"
    ]["blocking_slot_count"]
    security_hardening_report_blockers = policy["security_hardening"][
        "security_hardening_report_grade_validation_plan"
    ]["blockers"]
    policy["security_hardening"]["blockers"] = sorted(
        {*policy["security_hardening"].get("blockers", []), *security_hardening_report_blockers}
    )
    policy["security_hardening"]["functional_priority_profile"] = security_hardening_functional_profile(
        baseline_manifest=policy["security_hardening"]["security_hardening_baseline_manifest"],
        report_grade_validation_plan=policy["security_hardening"]["security_hardening_report_grade_validation_plan"],
    )
    attach_enterprise_control_manifest(
        policy["security_hardening"],
        item_number=119,
        profile_version="malicious-evidence-sandbox-evidence-manifest-v1",
        manifest_key="malicious_sandbox_evidence_manifest",
        hash_key="malicious_sandbox_evidence_manifest_hash",
        slots_key="malicious_sandbox_evidence_slots",
        trusted_diff=policy["security_hardening"]["trusted_malicious_sandbox_diff"],
        evidence_slots={
            "malicious_corpus_validation": "Trusted malicious corpus validation for parser crash isolation and preview safety",
            "os_sandbox_proof": "OS-level parser and preview sandbox proof",
        },
    )
    policy["security_hardening"]["malicious_sandbox_report_grade_validation_plan"] = (
        build_malicious_evidence_sandbox_report_grade_validation_plan(
            security_hardening=policy["security_hardening"],
            evidence_manifest=policy["security_hardening"]["malicious_sandbox_evidence_manifest"],
            trusted_diff=policy["security_hardening"]["trusted_malicious_sandbox_diff"],
        )
    )
    policy["security_hardening"]["malicious_sandbox_report_grade_validation_plan_hash"] = policy["security_hardening"][
        "malicious_sandbox_report_grade_validation_plan"
    ]["validation_plan_hash"]
    policy["security_hardening"]["malicious_sandbox_report_grade_ready_slot_count"] = policy["security_hardening"][
        "malicious_sandbox_report_grade_validation_plan"
    ]["ready_slot_count"]
    policy["security_hardening"]["malicious_sandbox_report_grade_blocking_slot_count"] = policy["security_hardening"][
        "malicious_sandbox_report_grade_validation_plan"
    ]["blocking_slot_count"]
    malicious_sandbox_report_blockers = policy["security_hardening"][
        "malicious_sandbox_report_grade_validation_plan"
    ]["blockers"]
    policy["security_hardening"]["blockers"] = sorted(
        {*policy["security_hardening"].get("blockers", []), *malicious_sandbox_report_blockers}
    )
    policy["security_hardening"]["core_accuracy_gates"] = [
        *security_hardening_core_accuracy_gates(
            trusted_diff=policy["security_hardening"]["trusted_security_hardening_diff"],
            evidence_manifest=policy["security_hardening"]["security_hardening_evidence_manifest"],
            baseline_manifest=policy["security_hardening"]["security_hardening_baseline_manifest"],
            report_grade_validation_plan=policy["security_hardening"][
                "security_hardening_report_grade_validation_plan"
            ],
        ),
        *malicious_evidence_sandbox_core_accuracy_gates(
            trusted_diff=policy["security_hardening"]["trusted_malicious_sandbox_diff"],
            evidence_manifest=policy["security_hardening"]["malicious_sandbox_evidence_manifest"],
            report_grade_validation_plan=policy["security_hardening"][
                "malicious_sandbox_report_grade_validation_plan"
            ],
        ),
    ]
    return policy


def build_license_record(raw_path: str) -> dict[str, object]:
    if not raw_path:
        return {"status": "not-required", "validation": "not-run"}
    path = Path(raw_path).expanduser().resolve()
    if not path.is_file():
        return {"path": str(path), "status": "operator-provided-file-missing", "validation": "missing"}
    try:
        data = path.read_bytes()
    except OSError:
        return {"path": str(path), "status": "operator-provided-file-unreadable", "validation": "unreadable"}
    return {
        "path": str(path),
        "status": "operator-provided-file",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "validation": "hash-recorded-no-network-activation",
    }


def build_permission_matrix(roles: dict[str, list[str]]) -> list[dict[str, object]]:
    permissions = sorted({permission for values in roles.values() for permission in values})
    return [
        {
            "permission": permission,
            "roles": [role for role, values in sorted(roles.items()) if permission in values],
        }
        for permission in permissions
    ]


def local_only_enterprise_functional_profile(
    *,
    auth_required: bool,
    deployment_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    deployment_manifest = deployment_manifest or {}
    report_grade_validation_plan = report_grade_validation_plan or {}
    return {
        "batch_id": FUNCTIONAL_OPS_BATCH_ID,
        "item_number": 61,
        "implementation_track": "local-only-enterprise-policy",
        "status": "usable-local-policy-external-review-required",
        "implemented_controls": {
            "telemetry_disabled": True,
            "evidence_uploads_disabled": True,
            "crash_uploads_disabled": True,
            "localhost_default_bind": True,
            "remote_bind_requires_auth_token": True,
            "auth_token_configured": auth_required,
            "upload_surface_inventory_emitted": bool(deployment_manifest.get("upload_surfaces")),
            "local_only_deployment_manifest_hash": str(deployment_manifest.get("manifest_hash") or ""),
            "local_only_report_grade_validation_plan_hash": str(
                report_grade_validation_plan.get("validation_plan_hash") or ""
            ),
            "hidden_upload_paths_known": False,
        },
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "local-only-deployment-manifest-emitted": bool(deployment_manifest.get("manifest_hash")),
                "upload-surface-inventory-emitted": bool(deployment_manifest.get("upload_surfaces")),
                "known-outbound-endpoint-inventory-empty": deployment_manifest.get("known_outbound_endpoint_count") == 0,
                "remote-bind-auth-boundary-declared": bool(
                    deployment_manifest.get("network_boundary", {}).get("remote_requires_auth_token")
                    if isinstance(deployment_manifest.get("network_boundary"), Mapping)
                    else False
                ),
                "local-only-report-grade-validation-plan-emitted": bool(
                    report_grade_validation_plan.get("validation_plan_hash")
                ),
            }.items()
            if passed
        ],
        "failed_validation_check_ids": [
            "trusted-local-only-deployment-policy-diff-required",
            "network-egress-test-not-attached",
            "remote-bind-auth-smoke-not-attached",
        ],
        "ready_for_commercial_release": False,
    }


def security_hardening_functional_profile(
    baseline_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    baseline_manifest = baseline_manifest or {}
    report_grade_validation_plan = report_grade_validation_plan or {}
    return {
        "batch_id": FUNCTIONAL_OPS_BATCH_ID,
        "item_number": 63,
        "implementation_track": "security-hardening",
        "status": "documented-and-partially-tested-independent-appsec-required",
        "implemented_controls": {
            "path_traversal_guardrails_documented": True,
            "archive_extraction_safety_documented": True,
            "report_html_escaping_documented": True,
            "active_content_preview_blocking_documented": True,
            "auth_token_remote_access_required": True,
            "crash_redaction_documented": True,
            "parser_crash_isolation_documented": True,
            "security_hardening_baseline_manifest_emitted": bool(baseline_manifest.get("manifest_hash")),
            "security_hardening_baseline_manifest_hash": str(baseline_manifest.get("manifest_hash") or ""),
            "security_hardening_report_grade_validation_plan_hash": str(
                report_grade_validation_plan.get("validation_plan_hash") or ""
            ),
            "os_level_parser_sandbox": False,
        },
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "security-hardening-baseline-manifest-emitted": bool(baseline_manifest.get("manifest_hash")),
                "security-control-inventory-emitted": bool(baseline_manifest.get("controls")),
                "independent-review-required-recorded": bool(baseline_manifest.get("independent_review_required")),
                "security-hardening-report-grade-validation-plan-emitted": bool(
                    report_grade_validation_plan.get("validation_plan_hash")
                ),
            }.items()
            if passed
        ],
        "failed_validation_check_ids": [
            "independent-appsec-review-not-attached",
            "malicious-evidence-sandbox-corpus-not-attached",
            "os-level-parser-sandbox-not-implemented",
            "full-path-archive-export-fuzz-suite-not-attached",
        ],
        "ready_for_commercial_release": False,
    }
