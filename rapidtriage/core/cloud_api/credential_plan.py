"""Report-grade validation plan of cloud credential handling."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ..audit import compute_sha256
from .constants import CLOUD_CREDENTIAL_REPORT_GRADE_VALIDATION_PLAN_VERSION
from .credentials import sensitive_header_names
from .validation_slots import evidence_slot, external_slot
from .values import mapping_field, stable_cloud_api_json_sha256, text_value


def credential_evidence_slots(
    *,
    credential_handling: Mapping[str, object],
    provider_scope_profile: Mapping[str, object],
    authority_manifest: Mapping[str, object],
    sensitive_headers: list[str],
) -> list[dict[str, object]]:
    authority_profile = mapping_field(credential_handling, "credential_authority_profile")
    trusted_diff = mapping_field(credential_handling, "credential_trusted_diff")
    redaction_complete = bool(credential_handling.get("headers_redacted")) and not bool(
        credential_handling.get("tokens_written_to_output")
    )
    no_raw_secret_serialization = authority_manifest.get("raw_secret_values_stored") is False and (
        authority_manifest.get("token_value_hash_recorded") is False
    )
    env_storage_boundary = credential_handling.get("credential_storage") == "environment-variable-only"
    provider_scope_ready = bool(provider_scope_profile.get("scope_inventory_captured"))
    legal_ready = bool(authority_manifest.get("legal_authority_record_present")) or bool(
        provider_scope_profile.get("legal_authority_record_present")
    )
    oauth_ready = bool(authority_manifest.get("oauth_consent_record_present"))
    vault_record_ready = bool(authority_manifest.get("vault_record_present"))
    rotation_record_ready = bool(authority_manifest.get("token_rotation_audit_record_present"))
    vault_integrated = bool(credential_handling.get("secure_token_vault_integrated"))
    rotation_enforced = bool(credential_handling.get("token_rotation_audit_present"))
    controlled_reveal_workflow = (
        credential_handling.get("controlled_reveal_policy") not in {"", "disabled-by-default", None}
        and bool(credential_handling.get("controlled_reveal_audit_integrated"))
    )
    rbac_enforced = bool(credential_handling.get("rbac_enforced"))
    trusted_diff_pass = trusted_diff.get("status") == "pass"
    return [
        evidence_slot(
            "cloud-credential-redaction-boundary",
            redaction_complete,
            [
                f"headers_redacted:{bool(credential_handling.get('headers_redacted'))}",
                f"tokens_written_to_output:{bool(credential_handling.get('tokens_written_to_output'))}",
                f"sensitive_header_count:{len(sensitive_headers)}",
            ],
            blocker="cloud-credential-redaction-required",
            otherwise="failed",
        ),
        evidence_slot(
            "cloud-credential-no-raw-secret-serialization",
            no_raw_secret_serialization,
            [
                f"raw_secret_values_stored:{authority_manifest.get('raw_secret_values_stored')}",
                f"token_value_hash_recorded:{authority_manifest.get('token_value_hash_recorded')}",
            ],
            blocker="cloud-credential-no-raw-secret-serialization-required",
            otherwise="failed",
        ),
        evidence_slot(
            "cloud-credential-environment-storage-boundary",
            env_storage_boundary,
            [f"credential_storage:{credential_handling.get('credential_storage', '')}"],
            blocker="cloud-credential-environment-storage-boundary-required",
            otherwise="external-required",
            external=True,
            required="Record the runtime token source without serializing the token value.",
        ),
        evidence_slot(
            "cloud-credential-authority-manifest",
            bool(authority_manifest.get("authority_manifest_sha256")),
            [
                f"authority_manifest_sha256:{authority_manifest.get('authority_manifest_sha256', '')}",
                f"authority_profile_version:{authority_profile.get('profile_version', '')}",
            ],
            blocker="cloud-credential-authority-manifest-required",
            otherwise="missing",
        ),
        evidence_slot(
            "cloud-credential-provider-scope-inventory",
            provider_scope_ready,
            [
                f"provider:{provider_scope_profile.get('provider', '')}",
                f"scope_count:{int(provider_scope_profile.get('scope_count') or 0)}",
            ],
            blocker="cloud-credential-provider-scope-inventory-required",
            otherwise="external-required",
            external=True,
            required="Attach provider/admin scope inventory and granted-scope evidence.",
        ),
        evidence_slot(
            "cloud-credential-legal-authority-record",
            legal_ready,
            [
                f"authority_manifest_legal:{bool(authority_manifest.get('legal_authority_record_present'))}",
                f"provider_scope_legal:{bool(provider_scope_profile.get('legal_authority_record_present'))}",
            ],
            blocker="cloud-credential-legal-authority-record-required",
            otherwise="external-required",
            external=True,
            required="Attach legal authority or case authorization before report-grade cloud credential claims.",
        ),
        evidence_slot(
            "cloud-credential-oauth-consent-record",
            oauth_ready,
            [f"oauth_consent_record_present:{oauth_ready}"],
            blocker="cloud-credential-oauth-consent-record-required",
            otherwise="external-required",
            external=True,
            required="Attach OAuth consent, account owner, client/app ID, and granted scope evidence.",
        ),
        evidence_slot(
            "cloud-credential-external-vault-record",
            vault_record_ready,
            [f"vault_record_present:{vault_record_ready}"],
            blocker="cloud-credential-enterprise-token-vault-required",
            otherwise="external-required",
            external=True,
            required="Attach a hash-only vault or token broker record ID; never serialize the token value.",
        ),
        evidence_slot(
            "cloud-credential-token-rotation-audit-record",
            rotation_record_ready,
            [f"token_rotation_audit_record_present:{rotation_record_ready}"],
            blocker="cloud-credential-token-rotation-revocation-audit-required",
            otherwise="external-required",
            external=True,
            required="Attach rotation, expiry, revocation, or collection-time access audit evidence.",
        ),
        evidence_slot(
            "cloud-credential-enterprise-token-vault-integration",
            vault_integrated,
            [f"secure_token_vault_integrated:{vault_integrated}"],
            blocker="cloud-credential-enterprise-token-vault-required",
            otherwise="external-required",
            external=True,
            required="Integrate an OS/enterprise secret vault before multi-user or report-defensible secret handling claims.",
        ),
        evidence_slot(
            "cloud-credential-controlled-reveal-workflow",
            controlled_reveal_workflow,
            [
                f"controlled_reveal_policy:{credential_handling.get('controlled_reveal_policy', '')}",
                f"raw_secret_reveal_allowed:{bool(credential_handling.get('raw_secret_reveal_allowed'))}",
            ],
            blocker="cloud-credential-controlled-reveal-workflow-required",
            otherwise="external-required",
            external=True,
            required="Implement gated reveal/export with analyst identity, reason, expiry, and immutable audit.",
        ),
        evidence_slot(
            "cloud-credential-rbac-enforcement",
            rbac_enforced,
            [f"rbac_enforced:{rbac_enforced}"],
            blocker="cloud-credential-rbac-enforcement-required",
            otherwise="external-required",
            external=True,
            required="Enforce role-based access before secret reveal, export, or cloud collection execution.",
        ),
        evidence_slot(
            "cloud-credential-token-rotation-revocation-enforcement",
            rotation_enforced,
            [f"token_rotation_audit_present:{rotation_enforced}"],
            blocker="cloud-credential-token-rotation-revocation-audit-required",
            otherwise="external-required",
            external=True,
            required="Verify token expiry, rotation, and revocation records against vault/provider audit logs.",
        ),
        evidence_slot(
            "cloud-credential-authority-audit-diff",
            trusted_diff_pass,
            [
                f"trusted_diff_status:{trusted_diff.get('status', 'missing')}",
                f"trusted_tool:{trusted_diff.get('trusted_tool', '')}",
            ],
            blocker="cloud-credential-authority-audit-diff-required",
            otherwise="external-required",
            external=True,
            required="Attach a passing provider OAuth, vault, native-audit, or legal authority diff.",
        ),
        external_slot(
            "cloud-credential-independent-review",
            ["independent_review:false"],
            blocker="cloud-credential-independent-review-required",
            required="Attach independent reviewer signoff before enterprise-vaulted or report-grade wording.",
        ),
    ]


def cloud_credential_report_grade_validation_plan(
    *,
    manifest_path: Path,
    credential_handling: Mapping[str, object],
    provider_scope_profile: Mapping[str, object],
    requests: Iterable[Mapping[str, object]],
) -> dict[str, object]:
    request_rows = list(requests)
    authority_manifest = mapping_field(credential_handling, "credential_authority_manifest")
    sensitive_headers = sensitive_header_names(request_rows)
    slots = credential_evidence_slots(
        credential_handling=credential_handling,
        provider_scope_profile=provider_scope_profile,
        authority_manifest=authority_manifest,
        sensitive_headers=sensitive_headers,
    )
    ready_slot_count = sum(1 for item in slots if item["ready"])
    blocking_slot_count = sum(1 for item in slots if item["blocking"])
    blocker_ids = sorted({str(item["blocker_id"]) for item in slots if item["blocking"] and item["blocker_id"]})
    plan: dict[str, object] = {
        "profile_version": CLOUD_CREDENTIAL_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 41,
        "gap_id": "#41",
        "batch_id": "commercial-uplift-041-045",
        "manifest_path": str(manifest_path.resolve()),
        "manifest_sha256": compute_sha256(manifest_path),
        "credential_storage": str(credential_handling.get("credential_storage") or ""),
        "bearer_token_env": str(credential_handling.get("bearer_token_env") or ""),
        "provider": text_value(provider_scope_profile.get("provider") or "not-declared"),
        "request_count": len(request_rows),
        "request_sensitive_header_names": sensitive_headers,
        "authority_manifest_sha256": str(authority_manifest.get("authority_manifest_sha256") or ""),
        "raw_secret_values_stored": bool(authority_manifest.get("raw_secret_values_stored")),
        "token_value_hash_recorded": bool(authority_manifest.get("token_value_hash_recorded")),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_slots": slots,
        "blockers": blocker_ids,
        "validation_commands": [
            "verify-cloud-credential-redaction-no-raw-secret-output",
            "attach-oauth-consent-scope-and-legal-authority-records",
            "attach-enterprise-vault-and-rotation-audit-records",
            "execute-controlled-reveal-rbac-audit-test",
            "run-provider-vault-legal-authority-trusted-diff",
            "independent-cloud-credential-security-review",
        ],
        "report_guidance": (
            "Use credential handling as redacted triage evidence only until OAuth consent, scope, legal "
            "authority, vault integration, controlled reveal, RBAC, rotation/revocation, trusted diff, "
            "and independent-review evidence are attached."
        ),
    }
    plan["validation_plan_sha256"] = stable_cloud_api_json_sha256(plan)
    return plan
