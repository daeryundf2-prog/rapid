"""Report-grade validation plan of a cloud API collection."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ..audit import compute_sha256
from .constants import (
    CLOUD_API_NATIVE_CAPABILITIES,
    CLOUD_API_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from .values import stable_cloud_api_json_sha256, text_value


def cloud_api_report_grade_validation_plan(
    *,
    manifest_path: Path,
    output_dir: Path,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    requests: Iterable[Mapping[str, object]],
    provider_scope_profile: Mapping[str, object],
    acquisition_manifest: Mapping[str, object],
    collection_strategy_profile: Mapping[str, object],
) -> dict[str, object]:
    request_rows = list(requests)
    request_count = len(request_rows)
    dry_run = bool(summary.get("dry_run"))
    response_hash_count = sum(1 for row in request_rows if row.get("response_sha256"))
    response_manifest_count = sum(
        1 for row in request_rows if isinstance(row.get("cloud_api_response_parser_manifest"), Mapping)
    )
    request_profile_count = sum(
        1 for row in request_rows if isinstance(row.get("request_acquisition_profile"), Mapping)
    )
    credential_authority_manifest = (
        credential_handling.get("credential_authority_manifest")
        if isinstance(credential_handling.get("credential_authority_manifest"), Mapping)
        else {}
    )
    trusted_diff = summary.get("cloud_api_trusted_diff") if isinstance(summary.get("cloud_api_trusted_diff"), Mapping) else {}
    pagination_declared = bool(collection_strategy_profile.get("pagination_policy_declared"))
    pagination_profiles = [
        row.get("pagination_execution_profile")
        for row in request_rows
        if isinstance(row.get("pagination_execution_profile"), Mapping)
    ]
    pagination_executed = any(profile.get("executed") for profile in pagination_profiles)
    pagination_page_count = sum(int(profile.get("page_count") or 0) for profile in pagination_profiles)
    delta_token_hash_count = sum(len(profile.get("delta_token_sha256s") or []) for profile in pagination_profiles)
    retry_declared = bool(collection_strategy_profile.get("request_retry_policy_declared"))
    acquisition_hash = text_value(acquisition_manifest.get("manifest_sha256") or "")

    def slot(
        slot_id: str,
        status: str,
        evidence: list[str],
        *,
        blocker: str = "",
        blocking: bool = False,
        external: bool = False,
        required: str = "",
    ) -> dict[str, object]:
        return {
            "slot_id": slot_id,
            "status": status,
            "ready": status == "complete",
            "blocking": blocking,
            "external_evidence_required": external,
            "blocker_id": blocker,
            "evidence": evidence,
            "required_before_report": required,
        }

    slots = [
        slot(
            "cloud-api-source-manifest-hash",
            "complete" if compute_sha256(manifest_path) else "missing",
            [f"manifest_sha256:{compute_sha256(manifest_path)}"],
            blocker="cloud-api-original-manifest-hash-required",
            blocking=not bool(compute_sha256(manifest_path)),
        ),
        slot(
            "cloud-api-acquisition-manifest",
            "complete" if acquisition_hash else "missing",
            [f"cloud_api_acquisition_manifest_sha256:{acquisition_hash}"] if acquisition_hash else [],
            blocker="cloud-api-acquisition-manifest-required",
            blocking=not bool(acquisition_hash),
        ),
        slot(
            "cloud-api-request-profile-inventory",
            "complete" if request_count > 0 and request_profile_count == request_count else "incomplete",
            [f"request_profiles:{request_profile_count}/{request_count}"],
            blocker="cloud-api-request-profile-inventory-required",
            blocking=request_count == 0 or request_profile_count != request_count,
        ),
        slot(
            "cloud-api-response-hash-sidecar-boundary",
            "complete" if dry_run or response_hash_count > 0 else "missing",
            [f"response_hash_count:{response_hash_count}", f"dry_run:{dry_run}"],
            blocker="cloud-api-response-hash-and-sidecar-required",
            blocking=not dry_run and response_hash_count == 0,
        ),
        slot(
            "cloud-api-response-parser-manifest",
            "complete" if request_count > 0 and response_manifest_count == request_count else "incomplete",
            [f"response_parser_manifests:{response_manifest_count}/{request_count}"],
            blocker="cloud-api-response-parser-manifest-required",
            blocking=request_count == 0 or response_manifest_count != request_count,
        ),
        slot(
            "cloud-api-credential-redaction-boundary",
            "complete"
            if bool(credential_handling.get("headers_redacted"))
            and not bool(credential_handling.get("tokens_written_to_output"))
            else "failed",
            [
                f"headers_redacted:{bool(credential_handling.get('headers_redacted'))}",
                f"tokens_written_to_output:{bool(credential_handling.get('tokens_written_to_output'))}",
            ],
            blocker="cloud-api-credential-redaction-required",
            blocking=not bool(credential_handling.get("headers_redacted"))
            or bool(credential_handling.get("tokens_written_to_output")),
        ),
        slot(
            "cloud-api-provider-scope-profile",
            "complete" if bool(provider_scope_profile.get("scope_inventory_captured")) else "external-required",
            [
                f"provider:{provider_scope_profile.get('provider', '')}",
                f"scope_count:{int(provider_scope_profile.get('scope_count') or 0)}",
            ],
            blocker="cloud-api-provider-scope-consent-legal-authority-required",
            blocking=not bool(provider_scope_profile.get("scope_inventory_captured")),
            external=not bool(provider_scope_profile.get("scope_inventory_captured")),
            required="Attach provider/admin scope inventory when the manifest did not declare scopes.",
        ),
        slot(
            "cloud-api-oauth-consent-legal-authority",
            "complete"
            if bool(credential_authority_manifest.get("oauth_consent_record_present"))
            and bool(provider_scope_profile.get("legal_authority_record_present"))
            else "external-required",
            [
                f"oauth_consent_record_present:{bool(credential_authority_manifest.get('oauth_consent_record_present'))}",
                f"legal_authority_record_present:{bool(provider_scope_profile.get('legal_authority_record_present'))}",
            ],
            blocker="cloud-api-provider-scope-consent-legal-authority-required",
            blocking=not (
                bool(credential_authority_manifest.get("oauth_consent_record_present"))
                and bool(provider_scope_profile.get("legal_authority_record_present"))
            ),
            external=not (
                bool(credential_authority_manifest.get("oauth_consent_record_present"))
                and bool(provider_scope_profile.get("legal_authority_record_present"))
            ),
            required="Attach OAuth consent, granted scopes, account owner, and legal authority records.",
        ),
        slot(
            "cloud-api-oauth-device-flow-capture",
            "external-required",
            [f"provider_specific_oauth_flow:{CLOUD_API_NATIVE_CAPABILITIES['provider_specific_oauth_flow']}"],
            blocker="cloud-api-provider-oauth-device-flow-required",
            blocking=True,
            external=True,
            required="Capture provider-specific OAuth/device-flow consent and access-token provenance.",
        ),
        slot(
            "cloud-api-pagination-delta-execution",
            "executed-provider-validation-required"
            if pagination_declared and pagination_executed
            else "declared-not-executed"
            if pagination_declared
            else "not-declared",
            [
                f"pagination_declared:{pagination_declared}",
                f"pagination_executed:{pagination_executed}",
                f"pagination_pages:{pagination_page_count}",
                f"delta_token_hashes:{delta_token_hash_count}",
            ],
            blocker="cloud-api-pagination-delta-execution-required",
            blocking=True,
            external=True,
            required="Attach provider known-answer fixtures/native API diff for next-link/page/delta-token semantics.",
        ),
        slot(
            "cloud-api-retry-throttle-backoff-validation",
            "declared-not-provider-validated" if retry_declared else "not-declared",
            [f"retry_declared:{retry_declared}"],
            blocker="cloud-api-retry-throttle-backoff-validation-required",
            blocking=True,
            external=True,
            required="Validate rate-limit, retry, throttle, and backoff behavior against provider responses.",
        ),
        slot(
            "cloud-api-provider-native-response-diff",
            "complete" if trusted_diff.get("status") == "pass" else "external-required",
            [
                f"trusted_diff_status:{trusted_diff.get('status', 'missing')}",
                f"trusted_tool:{trusted_diff.get('trusted_tool', '')}",
            ],
            blocker="cloud-api-provider-native-response-diff-required",
            blocking=trusted_diff.get("status") != "pass",
            external=trusted_diff.get("status") != "pass",
            required="Attach a passing provider-native/admin/API row diff for sampled responses.",
        ),
        slot(
            "cloud-api-legal-hold-export-package",
            "external-required",
            [f"provider_export_manifest_present:{bool(provider_scope_profile.get('provider_export_manifest_present'))}"],
            blocker="cloud-api-legal-hold-export-package-required",
            blocking=True,
            external=True,
            required="Attach legal hold/eDiscovery/export package evidence when provider completeness is claimed.",
        ),
        slot(
            "cloud-api-provider-schema-version-tracking",
            "external-required",
            [f"services:{','.join(sorted({text_value(row.get('service') or '') for row in request_rows if row.get('service')}))}"],
            blocker="cloud-api-provider-schema-version-tracking-required",
            blocking=True,
            external=True,
            required="Record provider API version, response schema version, and parser compatibility matrix.",
        ),
        slot(
            "independent-cloud-api-acquisition-review",
            "external-required",
            ["independent_review:false"],
            blocker="independent-cloud-api-acquisition-review-required",
            blocking=True,
            external=True,
            required="Attach independent reviewer signoff before court/report-grade provider-complete wording.",
        ),
    ]
    ready_slot_count = sum(1 for item in slots if item["ready"])
    blocking_slot_count = sum(1 for item in slots if item["blocking"])
    blocker_ids = sorted({str(item["blocker_id"]) for item in slots if item["blocking"] and item["blocker_id"]})
    plan: dict[str, object] = {
        "profile_version": CLOUD_API_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 40,
        "gap_id": "#40",
        "batch_id": "commercial-uplift-036-040",
        "functional_uplift_item_number": 56,
        "manifest_path": str(manifest_path.resolve()),
        "manifest_sha256": compute_sha256(manifest_path),
        "output_dir": str(output_dir.resolve()),
        "dry_run": dry_run,
        "request_count": int(summary.get("request_count") or 0),
        "collected_count": int(summary.get("collected_count") or 0),
        "validated_count": int(summary.get("validated_count") or 0),
        "provider": text_value(provider_scope_profile.get("provider") or "not-declared"),
        "scope_inventory_captured": bool(provider_scope_profile.get("scope_inventory_captured")),
        "cloud_api_acquisition_manifest_sha256": acquisition_hash,
        "response_parser_manifest_count": response_manifest_count,
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_slots": slots,
        "blockers": blocker_ids,
        "validation_commands": [
            "source-cloud-api-manifest-hash-and-authority-review",
            "provider-oauth-consent-scope-device-flow-capture",
            "provider-pagination-delta-retry-throttle-known-answer-run",
            "provider-native-admin-api-response-diff",
            "legal-hold-export-package-validation",
            "independent-cloud-api-acquisition-review",
        ],
        "report_guidance": (
            "Use collected response rows as triage pivots until OAuth authority, scope consent, "
            "pagination/delta, provider-native diff, legal-hold package, schema version, and independent "
            "review evidence are attached."
        ),
    }
    plan["validation_plan_sha256"] = stable_cloud_api_json_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan
