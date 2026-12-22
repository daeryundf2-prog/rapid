"""Report-grade validation plan of a cloud API collection."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ..audit import compute_sha256
from .constants import (
    CLOUD_API_NATIVE_CAPABILITIES,
    CLOUD_API_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from .pagination import pagination_execution_profiles
from .validation_slots import evidence_slot, external_slot
from .values import mapping_field, stable_cloud_api_json_sha256, text_value


def collection_evidence_slots(
    *,
    manifest_sha256: str,
    acquisition_hash: str,
    dry_run: bool,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    request_rows: list[Mapping[str, object]],
    response_manifest_count: int,
    provider_scope_profile: Mapping[str, object],
    collection_strategy_profile: Mapping[str, object],
) -> list[dict[str, object]]:
    request_count = len(request_rows)
    response_hash_count = sum(1 for row in request_rows if row.get("response_sha256"))
    request_profile_count = sum(
        1 for row in request_rows if isinstance(row.get("request_acquisition_profile"), Mapping)
    )
    credential_authority_manifest = mapping_field(credential_handling, "credential_authority_manifest")
    trusted_diff = mapping_field(summary, "cloud_api_trusted_diff")
    pagination_declared = bool(collection_strategy_profile.get("pagination_policy_declared"))
    pagination_profiles = pagination_execution_profiles(request_rows)
    pagination_executed = any(profile.get("executed") for profile in pagination_profiles)
    pagination_page_count = sum(int(profile.get("page_count") or 0) for profile in pagination_profiles)
    delta_token_hash_count = sum(len(profile.get("delta_token_sha256s") or []) for profile in pagination_profiles)
    retry_declared = bool(collection_strategy_profile.get("request_retry_policy_declared"))
    return [
        evidence_slot(
            "cloud-api-source-manifest-hash",
            bool(manifest_sha256),
            [f"manifest_sha256:{manifest_sha256}"],
            blocker="cloud-api-original-manifest-hash-required",
            otherwise="missing",
        ),
        evidence_slot(
            "cloud-api-acquisition-manifest",
            bool(acquisition_hash),
            [f"cloud_api_acquisition_manifest_sha256:{acquisition_hash}"] if acquisition_hash else [],
            blocker="cloud-api-acquisition-manifest-required",
            otherwise="missing",
        ),
        evidence_slot(
            "cloud-api-request-profile-inventory",
            request_count > 0 and request_profile_count == request_count,
            [f"request_profiles:{request_profile_count}/{request_count}"],
            blocker="cloud-api-request-profile-inventory-required",
            otherwise="incomplete",
        ),
        evidence_slot(
            "cloud-api-response-hash-sidecar-boundary",
            dry_run or response_hash_count > 0,
            [f"response_hash_count:{response_hash_count}", f"dry_run:{dry_run}"],
            blocker="cloud-api-response-hash-and-sidecar-required",
            otherwise="missing",
        ),
        evidence_slot(
            "cloud-api-response-parser-manifest",
            request_count > 0 and response_manifest_count == request_count,
            [f"response_parser_manifests:{response_manifest_count}/{request_count}"],
            blocker="cloud-api-response-parser-manifest-required",
            otherwise="incomplete",
        ),
        evidence_slot(
            "cloud-api-credential-redaction-boundary",
            bool(credential_handling.get("headers_redacted"))
            and not bool(credential_handling.get("tokens_written_to_output")),
            [
                f"headers_redacted:{bool(credential_handling.get('headers_redacted'))}",
                f"tokens_written_to_output:{bool(credential_handling.get('tokens_written_to_output'))}",
            ],
            blocker="cloud-api-credential-redaction-required",
            otherwise="failed",
        ),
        evidence_slot(
            "cloud-api-provider-scope-profile",
            bool(provider_scope_profile.get("scope_inventory_captured")),
            [
                f"provider:{provider_scope_profile.get('provider', '')}",
                f"scope_count:{int(provider_scope_profile.get('scope_count') or 0)}",
            ],
            blocker="cloud-api-provider-scope-consent-legal-authority-required",
            otherwise="external-required",
            external=True,
            required="Attach provider/admin scope inventory when the manifest did not declare scopes.",
        ),
        evidence_slot(
            "cloud-api-oauth-consent-legal-authority",
            bool(credential_authority_manifest.get("oauth_consent_record_present"))
            and bool(provider_scope_profile.get("legal_authority_record_present")),
            [
                f"oauth_consent_record_present:{bool(credential_authority_manifest.get('oauth_consent_record_present'))}",
                f"legal_authority_record_present:{bool(provider_scope_profile.get('legal_authority_record_present'))}",
            ],
            blocker="cloud-api-provider-scope-consent-legal-authority-required",
            otherwise="external-required",
            external=True,
            required="Attach OAuth consent, granted scopes, account owner, and legal authority records.",
        ),
        external_slot(
            "cloud-api-oauth-device-flow-capture",
            [f"provider_specific_oauth_flow:{CLOUD_API_NATIVE_CAPABILITIES['provider_specific_oauth_flow']}"],
            blocker="cloud-api-provider-oauth-device-flow-required",
            required="Capture provider-specific OAuth/device-flow consent and access-token provenance.",
        ),
        external_slot(
            "cloud-api-pagination-delta-execution",
            [
                f"pagination_declared:{pagination_declared}",
                f"pagination_executed:{pagination_executed}",
                f"pagination_pages:{pagination_page_count}",
                f"delta_token_hashes:{delta_token_hash_count}",
            ],
            blocker="cloud-api-pagination-delta-execution-required",
            status="executed-provider-validation-required"
            if pagination_declared and pagination_executed
            else "declared-not-executed"
            if pagination_declared
            else "not-declared",
            required="Attach provider known-answer fixtures/native API diff for next-link/page/delta-token semantics.",
        ),
        external_slot(
            "cloud-api-retry-throttle-backoff-validation",
            [f"retry_declared:{retry_declared}"],
            blocker="cloud-api-retry-throttle-backoff-validation-required",
            status="declared-not-provider-validated" if retry_declared else "not-declared",
            required="Validate rate-limit, retry, throttle, and backoff behavior against provider responses.",
        ),
        evidence_slot(
            "cloud-api-provider-native-response-diff",
            trusted_diff.get("status") == "pass",
            [
                f"trusted_diff_status:{trusted_diff.get('status', 'missing')}",
                f"trusted_tool:{trusted_diff.get('trusted_tool', '')}",
            ],
            blocker="cloud-api-provider-native-response-diff-required",
            otherwise="external-required",
            external=True,
            required="Attach a passing provider-native/admin/API row diff for sampled responses.",
        ),
        external_slot(
            "cloud-api-legal-hold-export-package",
            [f"provider_export_manifest_present:{bool(provider_scope_profile.get('provider_export_manifest_present'))}"],
            blocker="cloud-api-legal-hold-export-package-required",
            required="Attach legal hold/eDiscovery/export package evidence when provider completeness is claimed.",
        ),
        external_slot(
            "cloud-api-provider-schema-version-tracking",
            [f"services:{','.join(sorted({text_value(row.get('service') or '') for row in request_rows if row.get('service')}))}"],
            blocker="cloud-api-provider-schema-version-tracking-required",
            required="Record provider API version, response schema version, and parser compatibility matrix.",
        ),
        external_slot(
            "independent-cloud-api-acquisition-review",
            ["independent_review:false"],
            blocker="independent-cloud-api-acquisition-review-required",
            required="Attach independent reviewer signoff before court/report-grade provider-complete wording.",
        ),
    ]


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
    manifest_sha256 = compute_sha256(manifest_path)
    request_rows = list(requests)
    dry_run = bool(summary.get("dry_run"))
    response_manifest_count = sum(
        1 for row in request_rows if isinstance(row.get("cloud_api_response_parser_manifest"), Mapping)
    )
    acquisition_hash = text_value(acquisition_manifest.get("manifest_sha256") or "")
    slots = collection_evidence_slots(
        manifest_sha256=manifest_sha256,
        acquisition_hash=acquisition_hash,
        dry_run=dry_run,
        summary=summary,
        credential_handling=credential_handling,
        request_rows=request_rows,
        response_manifest_count=response_manifest_count,
        provider_scope_profile=provider_scope_profile,
        collection_strategy_profile=collection_strategy_profile,
    )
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
        "manifest_sha256": manifest_sha256,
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
    plan["validation_plan_sha256"] = stable_cloud_api_json_sha256(plan)
    return plan
