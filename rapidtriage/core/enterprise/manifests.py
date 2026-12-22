"""Control evidence manifests and stable hashing."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

from .constants import (
    LOCAL_ONLY_ENTERPRISE_GAP_ID,
    MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID,
    SECURITY_HARDENING_REVIEW_GAP_ID,
)


def stable_enterprise_sha256(payload: object) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def attach_enterprise_control_manifest(
    section: dict[str, object],
    *,
    item_number: int,
    profile_version: str,
    manifest_key: str,
    hash_key: str,
    slots_key: str,
    trusted_diff: Mapping[str, object],
    evidence_slots: Mapping[str, str],
) -> None:
    slots = {
        slot: {
            "status": "not-attached",
            "expected_material": description,
            "required_before_commercial_claim": True,
        }
        for slot, description in evidence_slots.items()
    }
    control_evidence_matrix = build_enterprise_control_evidence_matrix(
        item_number=item_number,
        section=section,
        slots=slots,
    )
    manifest: dict[str, object] = {
        "profile_version": profile_version,
        "item_number": item_number,
        "commercial_gap_ids": [f"#{item_number}"],
        "commercial_claim_allowed": False,
        "section_status": section.get("status", section.get("default", "")),
        "implemented_control_hash": stable_enterprise_sha256(section.get("implemented_controls", {})),
        "policy_snapshot_hash": stable_enterprise_sha256(
            {
                key: value
                for key, value in section.items()
                if key not in {"core_accuracy_gates", manifest_key, hash_key, slots_key}
            }
        ),
        slots_key: slots,
        "control_evidence_matrix": control_evidence_matrix,
        "control_evidence_matrix_hash": control_evidence_matrix["matrix_hash"],
        "trusted_diff_status": trusted_diff.get("status"),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "blockers": section.get("blockers", []),
    }
    manifest["manifest_hash"] = stable_enterprise_sha256(manifest)
    section[manifest_key] = manifest
    section[hash_key] = manifest["manifest_hash"]
    section[slots_key] = slots
    section["control_evidence_matrix_hash"] = manifest["control_evidence_matrix_hash"]


def build_enterprise_control_evidence_matrix(
    *,
    item_number: int,
    section: Mapping[str, object],
    slots: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    rows = []
    for slot_name, slot in sorted(slots.items()):
        row_core = {
            "slot": slot_name,
            "status": slot.get("status", ""),
            "attached": slot.get("status") not in {"not-attached", "missing", ""},
            "required_before_commercial_claim": bool(slot.get("required_before_commercial_claim")),
            "expected_material_hash": stable_enterprise_sha256(slot.get("expected_material", "")),
        }
        rows.append({**row_core, "row_hash": stable_enterprise_sha256(row_core)})
    matrix: dict[str, object] = {
        "profile_version": "enterprise-control-evidence-matrix-v1",
        "item_number": item_number,
        "section_status": section.get("status", section.get("default", "")),
        "section_snapshot_hash": stable_enterprise_sha256(
            {
                key: value
                for key, value in section.items()
                if key
                not in {
                    "core_accuracy_gates",
                    "functional_priority_profile",
                    "trusted_local_only_diff",
                    "trusted_license_diff",
                    "trusted_rbac_diff",
                    "trusted_multi_user_diff",
                    "trusted_collaboration_audit_diff",
                }
            }
        ),
        "slot_count": len(rows),
        "required_slot_count": sum(1 for row in rows if row["required_before_commercial_claim"]),
        "attached_slot_count": sum(1 for row in rows if row["attached"]),
        "missing_required_slot_count": sum(
            1 for row in rows if row["required_before_commercial_claim"] and not row["attached"]
        ),
        "rows": rows,
        "commercial_claim_allowed": False,
    }
    matrix["matrix_hash"] = stable_enterprise_sha256(matrix)
    return matrix


def build_local_only_deployment_manifest(policy: Mapping[str, object]) -> dict[str, object]:
    telemetry = policy.get("telemetry") if isinstance(policy.get("telemetry"), Mapping) else {}
    network = policy.get("network") if isinstance(policy.get("network"), Mapping) else {}
    crash_reporting = policy.get("crash_reporting") if isinstance(policy.get("crash_reporting"), Mapping) else {}
    upload_surfaces = [
        {
            "surface": "telemetry",
            "enabled": bool(telemetry.get("enabled")),
            "uploads_enabled": False,
            "egress_endpoint": "",
            "policy_field": "enterprise_policy.telemetry.enabled",
        },
        {
            "surface": "evidence_uploads",
            "enabled": bool(telemetry.get("evidence_uploads")),
            "uploads_enabled": bool(telemetry.get("evidence_uploads")),
            "egress_endpoint": "",
            "policy_field": "enterprise_policy.telemetry.evidence_uploads",
        },
        {
            "surface": "crash_uploads",
            "enabled": bool(telemetry.get("crash_uploads") or crash_reporting.get("uploads_enabled")),
            "uploads_enabled": bool(telemetry.get("crash_uploads") or crash_reporting.get("uploads_enabled")),
            "egress_endpoint": "",
            "policy_field": "enterprise_policy.telemetry.crash_uploads",
        },
    ]
    manifest: dict[str, object] = {
        "profile_version": "local-only-deployment-manifest-v1",
        "item_number": 61,
        "commercial_gap_ids": [LOCAL_ONLY_ENTERPRISE_GAP_ID],
        "commercial_claim_allowed": False,
        "policy_version": policy.get("policy_version", ""),
        "local_only_default": telemetry.get("default") == "local-only",
        "upload_surfaces": upload_surfaces,
        "upload_surface_count": len(upload_surfaces),
        "enabled_upload_surface_count": sum(1 for surface in upload_surfaces if surface["uploads_enabled"]),
        "known_outbound_endpoint_count": 0,
        "known_outbound_endpoints": [],
        "network_boundary": {
            "default_bind": network.get("default_bind", ""),
            "localhost_default": network.get("default_bind") in {"127.0.0.1", "localhost", "::1"},
            "remote_requires_auth_token": bool(network.get("remote_requires_auth_token")),
            "auth_token_configured": bool(network.get("auth_token_configured")),
        },
        "crash_boundary": {
            "status": crash_reporting.get("status", ""),
            "uploads_enabled": bool(crash_reporting.get("uploads_enabled")),
            "operator_upload_required": bool(crash_reporting.get("operator_upload_required")),
        },
        "verification_commands": [
            "rapidtriage enterprise-policy --json",
            "RAPIDTRIAGE_AUTH_TOKEN=token rapidtriage web --host 0.0.0.0 --dry-run-auth-check",
            "network egress smoke with packet/log capture showing no telemetry/evidence/crash upload",
        ],
        "evidence_slots": {
            "network_egress_smoke": "External packet/log capture proving no telemetry/evidence/crash upload endpoints are contacted",
            "remote_bind_auth_smoke": "Remote-bind smoke proving non-local access requires RAPIDTRIAGE_AUTH_TOKEN",
            "deployment_policy_signoff": "Enterprise deployment policy review for local-only operation",
        },
        "commercial_blockers": [
            "network-egress-test-not-attached",
            "remote-bind-auth-smoke-not-attached",
            "trusted-local-only-deployment-policy-diff-required",
        ],
        "validation_status": "implemented-usable-external-egress-smoke-required",
    }
    manifest["manifest_hash"] = stable_enterprise_sha256(manifest)
    return manifest


def build_security_hardening_baseline_manifest(section: Mapping[str, object]) -> dict[str, object]:
    controls = [
        {
            "control": "path_traversal_guardrails",
            "status": "documented",
            "scope": "file preview, export, archive handling, case paths",
            "external_validation_required": "path/archive traversal fuzz suite",
        },
        {
            "control": "archive_extraction_safety",
            "status": "documented",
            "scope": "bounded extraction and explicit output paths",
            "external_validation_required": "malicious archive corpus",
        },
        {
            "control": "report_html_escaping",
            "status": "documented",
            "scope": "report and viewer rendering",
            "external_validation_required": "HTML/script injection regression corpus",
        },
        {
            "control": "active_content_preview_blocking",
            "status": "partially-implemented",
            "scope": "source preview metadata and no-exec renderer guidance",
            "external_validation_required": "malicious evidence preview corpus",
        },
        {
            "control": "remote_auth_token_guard",
            "status": "implemented-baseline",
            "scope": "non-local web/API exposure",
            "external_validation_required": "remote bind auth smoke",
        },
        {
            "control": "crash_redaction",
            "status": "documented-local",
            "scope": "local crash files and operator export",
            "external_validation_required": "redaction fixture corpus",
        },
        {
            "control": "parser_crash_isolation",
            "status": "partial",
            "scope": "crash isolation metadata; OS sandbox remains missing",
            "external_validation_required": "hostile parser corpus and OS sandbox proof",
        },
    ]
    manifest: dict[str, object] = {
        "profile_version": "security-hardening-baseline-manifest-v1",
        "item_number": 63,
        "commercial_gap_ids": [SECURITY_HARDENING_REVIEW_GAP_ID, MALICIOUS_EVIDENCE_SANDBOXING_GAP_ID],
        "section_status": section.get("status", ""),
        "control_count": len(controls),
        "controls": controls,
        "preview_sandboxing": section.get("preview_sandboxing", ""),
        "parser_sandboxing": section.get("parser_sandboxing", ""),
        "independent_review_required": bool(section.get("independent_review_required")),
        "commercial_blockers": [
            "independent-appsec-review-not-attached",
            "malicious-evidence-sandbox-corpus-not-attached",
            "os-level-parser-sandbox-not-implemented",
            "full-path-archive-export-fuzz-suite-not-attached",
        ],
        "validation_status": "implemented-baseline-external-appsec-required",
    }
    manifest["manifest_hash"] = stable_enterprise_sha256(manifest)
    return manifest
