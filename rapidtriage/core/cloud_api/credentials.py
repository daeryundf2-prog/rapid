"""Credential handling, authority manifest and credential uplift evidence."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..audit import compute_sha256
from .constants import (
    CLOUD_CREDENTIAL_SECURITY_BLOCKERS,
    CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER,
    CLOUD_CREDENTIAL_TRUSTED_TOOLS,
)
from .transport import is_sensitive_header
from .values import stable_cloud_api_json_sha256, text_value


def request_credential_handling(prepared: Mapping[str, object]) -> dict[str, object]:
    headers = dict(prepared.get("headers") or {})
    sensitive_headers = [
        str(key)
        for key in headers
        if is_sensitive_header(key)
    ]
    return {
        "sensitive_header_names": sensitive_headers,
        "sensitive_values_redacted": True,
        "bearer_token_env_used": str(prepared.get("bearer_token_env") or ""),
        "tokens_written_to_output": False,
        "commercial_gap_ids": ["#41"],
        "secure_token_vault_integrated": False,
        "token_value_sha256_recorded": False,
        "controlled_reveal_policy": "disabled-by-default",
        "raw_secret_reveal_allowed": False,
        "legal_warning": "Credential-bearing requests are redacted in output. Confirm legal authority, API scopes, and token handling before collection.",
        "credential_strategy_profile": {
            "profile_version": "cloud-request-credential-strategy-v1",
            "selected_track": "redacted-request-header-inventory",
            "raw_secret_output_allowed": False,
            "authority_audit_required": True,
        },
    }


def cloud_credential_strategy_profile(credential_handling: Mapping[str, object]) -> dict[str, object]:
    return {
        "profile_version": "cloud-credential-strategy-v1",
        "selected_track": "environment-token-redaction-with-external-authority-audit",
        "credential_storage": str(credential_handling.get("credential_storage") or ""),
        "bearer_token_env": str(credential_handling.get("bearer_token_env") or ""),
        "raw_token_output_allowed": False,
        "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
        "headers_redacted": bool(credential_handling.get("headers_redacted")),
        "controlled_reveal_policy": str(credential_handling.get("controlled_reveal_policy") or "disabled-by-default"),
        "raw_secret_reveal_allowed": bool(credential_handling.get("raw_secret_reveal_allowed")),
        "secure_token_vault_integrated": bool(credential_handling.get("secure_token_vault_integrated")),
        "token_rotation_audit_present": bool(credential_handling.get("token_rotation_audit_present")),
        "scope_capture_status": str(credential_handling.get("scope_capture_status") or "not-captured"),
        "blockers": [
            "provider-oauth-consent-record-not-captured",
            "provider-scope-inventory-not-captured",
            "secure-token-vault-not-integrated",
            "token-rotation-and-revocation-audit-not-captured",
            CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER,
        ],
        "required_before_report": [
            "record provider OAuth consent, scopes, account owner, and legal authority",
            "store or broker tokens through an OS/enterprise secret vault for multi-user deployments",
            "record token rotation/revocation audit and expiry policy",
            "attach provider/vault/legal authority diff evidence before claiming enterprise credential handling",
        ],
    }


def cloud_credential_security_assessment(credential_handling: Mapping[str, object]) -> dict[str, object]:
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#41"],
        "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
        "headers_redacted": bool(credential_handling.get("headers_redacted")),
        "credential_storage": str(credential_handling.get("credential_storage") or ""),
        "controlled_reveal_policy": str(credential_handling.get("controlled_reveal_policy") or ""),
        "raw_secret_reveal_allowed": bool(credential_handling.get("raw_secret_reveal_allowed")),
        "secure_token_vault_integrated": bool(credential_handling.get("secure_token_vault_integrated")),
        "token_rotation_audit_present": bool(credential_handling.get("token_rotation_audit_present")),
        "ready_for_court_report": False,
        "blockers": [*CLOUD_CREDENTIAL_SECURITY_BLOCKERS, CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER],
        "recommended_validation": [
            "Record provider OAuth consent, granted scopes, account owner, legal authority, and API version before collection.",
            "Use an OS/enterprise secret vault or short-lived token broker before report-grade multi-user deployment.",
        ],
    }


def cloud_credential_authority_profile(
    *,
    credential_handling: Mapping[str, object],
    provider_scope_profile: Mapping[str, object],
    requests: Iterable[Mapping[str, object]],
) -> dict[str, object]:
    request_rows = list(requests)
    sensitive_headers = sorted(
        {
            str(header)
            for request in request_rows
            for header in (
                request.get("credential_handling", {}).get("sensitive_header_names", [])
                if isinstance(request.get("credential_handling"), Mapping)
                else []
            )
            if str(header)
        }
    )
    return {
        "profile_version": "cloud-credential-authority-v1",
        "selected_track": "redacted-env-token-with-external-authority-records",
        "provider_scope_profile_linked": bool(provider_scope_profile),
        "provider": str(provider_scope_profile.get("provider") or "not-declared"),
        "scope_inventory_captured": bool(provider_scope_profile.get("scope_inventory_captured")),
        "scope_count": int(provider_scope_profile.get("scope_count") or 0),
        "legal_authority_record_present": bool(provider_scope_profile.get("legal_authority_record_present")),
        "oauth_consent_status": str(provider_scope_profile.get("oauth_consent_status") or "external-record-required"),
        "controlled_reveal_policy": str(credential_handling.get("controlled_reveal_policy") or "disabled-by-default"),
        "raw_secret_reveal_allowed": bool(credential_handling.get("raw_secret_reveal_allowed")),
        "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
        "token_hash_or_secret_fingerprint_recorded": False,
        "request_sensitive_header_count": len(sensitive_headers),
        "request_sensitive_header_names": sensitive_headers,
        "vault_integration_status": "integrated"
        if credential_handling.get("secure_token_vault_integrated")
        else "not-integrated",
        "token_rotation_audit_status": "captured"
        if credential_handling.get("token_rotation_audit_present")
        else "not-captured",
        "audit_required": bool(credential_handling.get("audit_required")),
        "ready_for_court_report": False,
        "blockers": [
            "provider-oauth-consent-record-required",
            "enterprise-vault-record-required",
            "token-rotation-revocation-audit-required",
            CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER,
        ],
        "required_before_report": [
            "attach provider OAuth consent, granted scopes, account ownership, and legal authority records",
            "record enterprise vault or token broker record IDs without storing raw token values",
            "capture token rotation, revocation, and collection-time access audit evidence",
            "attach a passing credential authority/audit diff before enterprise-vaulted or report-defensible claims",
        ],
    }


def cloud_credential_authority_manifest(
    *,
    manifest: Mapping[str, object],
    manifest_path: Path,
    provider_scope_profile: Mapping[str, object],
    credential_handling: Mapping[str, object],
    requests: Iterable[Mapping[str, object]],
) -> dict[str, object]:
    request_rows = list(requests)
    sensitive_headers = sorted(
        {
            str(header)
            for request in request_rows
            for header in (
                request.get("credential_handling", {}).get("sensitive_header_names", [])
                if isinstance(request.get("credential_handling"), Mapping)
                else []
            )
            if str(header)
        }
    )
    oauth_consent_record = text_value(
        manifest.get("oauth_consent_record")
        or manifest.get("consent_record_id")
        or manifest.get("oauth_consent_record_id")
    )
    vault_record = text_value(
        manifest.get("vault_record_id")
        or manifest.get("token_vault_record")
        or manifest.get("secure_token_vault_record")
    )
    rotation_record = text_value(
        manifest.get("token_rotation_audit_record")
        or manifest.get("rotation_record_id")
        or manifest.get("revocation_audit_record")
    )
    legal_authority = text_value(
        manifest.get("legal_authority")
        or manifest.get("authority_record_id")
        or manifest.get("legal_authority_id")
    )
    manifest_payload: dict[str, object] = {
        "manifest_version": "cloud-credential-authority-manifest-v1",
        "item_number": 41,
        "batch_id": "commercial-uplift-041-045",
        "selected_track": "hash-only-external-authority-record-inventory",
        "manifest_path": str(manifest_path.resolve()),
        "manifest_sha256": compute_sha256(manifest_path),
        "provider": text_value(provider_scope_profile.get("provider") or "not-declared"),
        "scope_inventory_captured": bool(provider_scope_profile.get("scope_inventory_captured")),
        "scope_count": int(provider_scope_profile.get("scope_count") or 0),
        "scope_hashes": list(provider_scope_profile.get("scope_hashes") or []),
        "legal_authority_record_present": bool(legal_authority),
        "legal_authority_record_sha256": hashlib.sha256(legal_authority.encode("utf-8")).hexdigest()
        if legal_authority
        else "",
        "oauth_consent_record_present": bool(oauth_consent_record),
        "oauth_consent_record_sha256": hashlib.sha256(oauth_consent_record.encode("utf-8")).hexdigest()
        if oauth_consent_record
        else "",
        "vault_record_present": bool(vault_record),
        "vault_record_sha256": hashlib.sha256(vault_record.encode("utf-8")).hexdigest() if vault_record else "",
        "token_rotation_audit_record_present": bool(rotation_record),
        "token_rotation_audit_record_sha256": hashlib.sha256(rotation_record.encode("utf-8")).hexdigest()
        if rotation_record
        else "",
        "request_sensitive_header_names": sensitive_headers,
        "raw_secret_values_stored": False,
        "token_value_hash_recorded": False,
        "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
        "headers_redacted": bool(credential_handling.get("headers_redacted")),
        "controlled_reveal_policy": text_value(
            credential_handling.get("controlled_reveal_policy") or "disabled-by-default"
        ),
        "raw_secret_reveal_allowed": bool(credential_handling.get("raw_secret_reveal_allowed")),
        "secure_token_vault_integrated": bool(credential_handling.get("secure_token_vault_integrated")),
        "token_rotation_audit_integrated": bool(credential_handling.get("token_rotation_audit_present")),
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "credential-authority-manifest-emitted": True,
                "raw-secret-values-not-stored": True,
                "headers-redacted": bool(credential_handling.get("headers_redacted")),
                "tokens-not-written-to-output": not bool(credential_handling.get("tokens_written_to_output")),
                "controlled-reveal-disabled": credential_handling.get("controlled_reveal_policy")
                == "disabled-by-default"
                and not bool(credential_handling.get("raw_secret_reveal_allowed")),
                "scope-inventory-captured": bool(provider_scope_profile.get("scope_inventory_captured")),
                "legal-authority-record-declared": bool(legal_authority),
                "oauth-consent-record-declared": bool(oauth_consent_record),
                "external-vault-record-declared": bool(vault_record),
                "rotation-audit-record-declared": bool(rotation_record),
            }.items()
            if passed
        ],
        "failed_validation_check_ids": [
            check
            for check, failed in {
                "oauth-consent-record-missing": not bool(oauth_consent_record),
                "legal-authority-record-missing": not bool(legal_authority),
                "external-vault-record-missing": not bool(vault_record),
                "rotation-audit-record-missing": not bool(rotation_record),
                "enterprise-token-vault-not-integrated": not bool(
                    credential_handling.get("secure_token_vault_integrated")
                ),
                "token-rotation-audit-not-integrated": not bool(
                    credential_handling.get("token_rotation_audit_present")
                ),
                CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER: True,
            }.items()
            if failed
        ],
        "commercial_blockers": [
            "enterprise-token-vault-integration-required",
            "token-rotation-revocation-audit-required",
            "provider-oauth-consent-record-required",
            CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER,
        ],
        "ready_for_court_report": False,
    }
    manifest_payload["authority_manifest_sha256"] = stable_cloud_api_json_sha256(
        {key: value for key, value in manifest_payload.items() if key != "authority_manifest_sha256"}
    )
    return manifest_payload


def cloud_credential_commercial_uplift_evidence(
    *,
    manifest_path: Path,
    credential_handling: Mapping[str, object],
    requests: list[dict[str, object]],
) -> dict[str, object]:
    assessment = cloud_credential_security_assessment(credential_handling)
    authority_profile = (
        credential_handling.get("credential_authority_profile")
        if isinstance(credential_handling.get("credential_authority_profile"), Mapping)
        else {}
    )
    authority_manifest = (
        credential_handling.get("credential_authority_manifest")
        if isinstance(credential_handling.get("credential_authority_manifest"), Mapping)
        else {}
    )
    report_grade_validation_plan = (
        credential_handling.get("credential_report_grade_validation_plan")
        if isinstance(credential_handling.get("credential_report_grade_validation_plan"), Mapping)
        else {}
    )
    trusted_diff = (
        credential_handling.get("credential_trusted_diff")
        if isinstance(credential_handling.get("credential_trusted_diff"), Mapping)
        else {}
    )
    request_sensitive_headers = [
        header
        for request in requests
        for header in (
            request.get("credential_handling", {}).get("sensitive_header_names", [])
            if isinstance(request.get("credential_handling"), Mapping)
            else []
        )
    ]
    return {
        "batch_id": "commercial-uplift-041-045",
        "item_numbers": [41],
        "implementation_track": "cloud-credential-handling",
        "objective": "Expose token redaction, storage boundary, scope/audit blockers, and legal authority requirements.",
        "reportability_decision": cloud_credential_reportability_decision(
            credential_handling=credential_handling,
            failed_validation_check_ids=[
                "provider_oauth_consent_record",
                "provider_scope_inventory",
                "secure_token_vault",
                "token_rotation_audit",
            ],
            commercial_blockers=list(assessment.get("blockers") or CLOUD_CREDENTIAL_SECURITY_BLOCKERS),
            trusted_diff=trusted_diff,
        ),
        "source_refs": [
            f"manifest_path:{manifest_path.resolve()}",
            f"manifest_sha256:{compute_sha256(manifest_path)}",
            f"credential_storage:{credential_handling.get('credential_storage', '')}",
            f"bearer_token_env:{credential_handling.get('bearer_token_env', '')}",
            f"credential_authority_manifest_sha256:{authority_manifest.get('authority_manifest_sha256', '')}",
            f"credential_report_grade_validation_plan_sha256:{report_grade_validation_plan.get('validation_plan_sha256', '')}",
        ],
        "credential_strategy_profile": (
            dict(credential_handling["credential_strategy_profile"])
            if isinstance(credential_handling.get("credential_strategy_profile"), Mapping)
            else {}
        ),
        "credential_authority_profile": dict(authority_profile),
        "credential_authority_manifest": dict(authority_manifest),
        "passed_validation_check_ids": [
            "headers_redacted",
            "tokens_not_written",
            "controlled_reveal_disabled",
            "credential_authority_profile_present",
            "credential_authority_manifest_present",
            "credential_report_grade_validation_plan_present",
        ]
        if credential_handling.get("headers_redacted")
        and not credential_handling.get("tokens_written_to_output")
        and authority_profile
        and authority_manifest
        and report_grade_validation_plan
        else [],
        "failed_validation_check_ids": [
            "provider_oauth_consent_record",
            "provider_scope_inventory",
            "secure_token_vault",
            "token_rotation_audit",
        ],
        "request_sensitive_header_names": sorted(set(str(item) for item in request_sensitive_headers)),
        "trusted_diff": dict(trusted_diff) if trusted_diff else {
            "status": "missing",
            "blocker_id": CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER,
            "required_tools": sorted(CLOUD_CREDENTIAL_TRUSTED_TOOLS),
        },
        "commercial_blockers": list(assessment.get("blockers") or CLOUD_CREDENTIAL_SECURITY_BLOCKERS),
        "large_data_controls": {
            "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
            "headers_redacted": bool(credential_handling.get("headers_redacted")),
            "controlled_reveal_disabled": credential_handling.get("controlled_reveal_policy")
            == "disabled-by-default"
            and not bool(credential_handling.get("raw_secret_reveal_allowed")),
            "credential_authority_profile_present": bool(authority_profile),
            "credential_authority_profile_linked_to_provider_scope": bool(
                authority_profile.get("provider_scope_profile_linked")
            ),
            "credential_authority_manifest_present": bool(authority_manifest),
            "credential_authority_manifest_hash": str(authority_manifest.get("authority_manifest_sha256") or ""),
            "credential_report_grade_validation_plan_present": bool(report_grade_validation_plan),
            "credential_report_grade_validation_plan_hash": str(
                report_grade_validation_plan.get("validation_plan_sha256") or ""
            ),
            "credential_report_grade_ready_slot_count": int(
                report_grade_validation_plan.get("ready_slot_count") or 0
            ),
            "credential_report_grade_blocking_slot_count": int(
                report_grade_validation_plan.get("blocking_slot_count") or 0
            ),
            "raw_secret_values_stored": bool(authority_manifest.get("raw_secret_values_stored")),
            "oauth_consent_record_declared": bool(authority_manifest.get("oauth_consent_record_present")),
            "external_vault_record_declared": bool(authority_manifest.get("vault_record_present")),
            "rotation_audit_record_declared": bool(
                authority_manifest.get("token_rotation_audit_record_present")
            ),
            "secure_token_vault_integrated": bool(credential_handling.get("secure_token_vault_integrated")),
            "token_rotation_audit_present": bool(credential_handling.get("token_rotation_audit_present")),
        },
        "next_internal_step": "Integrate OS/enterprise token vault, OAuth scope capture, consent evidence, and token rotation/revocation audit.",
        "external_evidence_required": True,
    }


def cloud_credential_reportability_decision(
    *,
    credential_handling: Mapping[str, object],
    failed_validation_check_ids: list[str],
    commercial_blockers: list[str],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = set(commercial_blockers)
    blockers.update(f"check:{item}" for item in failed_validation_check_ids)
    trusted_diff = trusted_diff or {}
    if trusted_diff.get("status") != "pass":
        blockers.add(CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER)
    return {
        "profile_version": "cloud-credential-reportability-decision-v1",
        "commercial_gap_ids": ["#41"],
        "decision": "do-not-report-cloud-credential-handling-as-enterprise-vaulted",
        "allowed_use": "redacted-credential-handling-triage-pivot",
        "blockers": sorted(blockers),
        "failed_validation_check_ids": list(failed_validation_check_ids),
        "credential_storage": str(credential_handling.get("credential_storage") or ""),
        "headers_redacted": bool(credential_handling.get("headers_redacted")),
        "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
        "controlled_reveal_policy": str(credential_handling.get("controlled_reveal_policy") or ""),
        "raw_secret_reveal_allowed": bool(credential_handling.get("raw_secret_reveal_allowed")),
        "credential_authority_profile_present": isinstance(
            credential_handling.get("credential_authority_profile"), Mapping
        ),
        "credential_authority_manifest_present": isinstance(
            credential_handling.get("credential_authority_manifest"), Mapping
        ),
        "ready_for_court_report": False,
        "required_before_report": [
            "attach OAuth consent and provider scope evidence",
            "integrate or document enterprise token vault handling",
            "record token rotation/revocation audit and legal authority sign-off",
            "attach a passing credential authority/audit diff from provider, vault, or legal sign-off records",
        ],
    }
