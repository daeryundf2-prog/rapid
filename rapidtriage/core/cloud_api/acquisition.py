"""Acquisition profiles and manifests of collected requests."""

from __future__ import annotations

import hashlib
import urllib.request
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..audit import compute_sha256
from .constants import (
    CLOUD_API_NATIVE_CAPABILITIES,
    CLOUD_API_TRUSTED_DIFF_BLOCKER,
    DEFAULT_CLOUD_API_BACKOFF_SECONDS,
    DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
    DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS,
    DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
    FUNCTIONAL_EXPANSION_BATCH_ID,
    RETRYABLE_HTTP_STATUS,
)
from .values import stable_cloud_api_json_sha256, text_value


def cloud_api_collection_strategy_profile(
    *,
    manifest_path: Path,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    requests: Iterable[Mapping[str, object]],
    provider_scope_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    request_rows = list(requests)
    services = sorted({str(row.get("service") or "cloud-api") for row in request_rows if row.get("service")})
    provider_scope_profile = provider_scope_profile or {}
    pagination_declared = any(
        isinstance(row.get("request_acquisition_profile"), Mapping)
        and row.get("request_acquisition_profile", {}).get("pagination_mode") not in {"", "none"}
        for row in request_rows
    )
    retry_declared = any(
        isinstance(row.get("request_acquisition_profile"), Mapping)
        and int(row.get("request_acquisition_profile", {}).get("retry_max_attempts") or 1) > 1
        for row in request_rows
    )
    pagination_profiles = [
        row.get("pagination_execution_profile")
        for row in request_rows
        if isinstance(row.get("pagination_execution_profile"), Mapping)
    ]
    pagination_executed = any(profile.get("executed") for profile in pagination_profiles)
    pagination_page_count = sum(int(profile.get("page_count") or 0) for profile in pagination_profiles)
    delta_token_hash_count = sum(len(profile.get("delta_token_sha256s") or []) for profile in pagination_profiles)
    return {
        "profile_version": "cloud-api-collection-strategy-v1",
        "selected_track": "manifest-driven-bounded-api-collection",
        "manifest_path": str(manifest_path.resolve()),
        "services": services,
        "provider_scope_profile": dict(provider_scope_profile),
        "request_count": int(summary.get("request_count") or 0),
        "collected_count": int(summary.get("collected_count") or 0),
        "dry_run": bool(summary.get("dry_run")),
        "max_response_bytes": DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
        "timeout_seconds": DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
        "request_retry_policy_declared": retry_declared,
        "pagination_policy_declared": pagination_declared,
        "pagination_policy_executed": pagination_executed,
        "pagination_execution_profile_count": len(pagination_profiles),
        "pagination_page_count": pagination_page_count,
        "delta_token_hash_count": delta_token_hash_count,
        "response_hashing_enabled": bool(summary.get("dry_run")) or any(row.get("response_sha256") for row in request_rows),
        "credential_strategy_track": (
            credential_handling.get("credential_strategy_profile", {}).get("selected_track")
            if isinstance(credential_handling.get("credential_strategy_profile"), Mapping)
            else ""
        ),
        "provider_specific_oauth_flow": CLOUD_API_NATIVE_CAPABILITIES["provider_specific_oauth_flow"],
        "provider_scope_discovery": CLOUD_API_NATIVE_CAPABILITIES["provider_scope_discovery"],
        "bounded_pagination_execution": CLOUD_API_NATIVE_CAPABILITIES["bounded_pagination_execution"],
        "pagination_backoff_delta_complete": pagination_executed and delta_token_hash_count > 0,
        "message_or_object_reportable": False,
        "blockers": [
            "provider-specific-oauth-flow-not-implemented",
            "provider-scope-discovery-and-consent-capture-not-implemented",
            "provider-known-answer-pagination-delta-validation-required",
            "provider-api-known-answer-corpus-not-attached",
            CLOUD_API_TRUSTED_DIFF_BLOCKER,
        ],
        "required_before_report": [
            "capture OAuth/device-flow consent, granted scopes, account ownership, and legal hold context",
            "record provider API version, pagination, retry/backoff, delta token, and response schema behavior",
            "hash every response and diff representative rows against provider-native admin/export views",
            "document rate limits, incomplete pages, deleted-state, and retention limitations",
        ],
    }


def cloud_api_provider_scope_profile(manifest: Mapping[str, object]) -> dict[str, object]:
    provider = text_value(manifest.get("provider") or manifest.get("service") or "")
    account = text_value(manifest.get("account") or manifest.get("account_id") or manifest.get("tenant") or "")
    scopes = manifest.get("scopes") or manifest.get("scope") or []
    if isinstance(scopes, str):
        scope_values = [scopes]
    elif isinstance(scopes, list):
        scope_values = [text_value(item) for item in scopes if text_value(item)]
    else:
        scope_values = []
    legal_authority = text_value(manifest.get("legal_authority") or manifest.get("authority_record_id") or "")
    export_manifest = text_value(manifest.get("provider_export_manifest") or manifest.get("export_manifest") or "")
    return {
        "profile_version": "cloud-api-provider-scope-v1",
        "provider": provider or "not-declared",
        "account_or_tenant_declared": bool(account),
        "account_or_tenant_sha256": hashlib.sha256(account.encode("utf-8")).hexdigest() if account else "",
        "scope_count": len(scope_values),
        "scope_hashes": [hashlib.sha256(scope.encode("utf-8")).hexdigest() for scope in scope_values],
        "scope_inventory_captured": bool(scope_values),
        "legal_authority_record_present": bool(legal_authority),
        "provider_export_manifest_present": bool(export_manifest),
        "provider_scope_discovery_status": "manifest-declared" if scope_values else "not-captured",
        "oauth_consent_status": "external-record-required",
        "legal_hold_status": "external-record-required",
        "required_before_report": [
            "capture provider, account or tenant, selected API scopes, consent record, and legal authority record",
            "hash and preserve the provider export/API manifest plus original response package",
            "validate scope inventory against provider admin/audit views before provider-complete claims",
        ],
    }


def cloud_api_request_acquisition_profile(prepared: Mapping[str, object]) -> dict[str, object]:
    retry = prepared.get("retry") if isinstance(prepared.get("retry"), Mapping) else {}
    pagination = prepared.get("pagination") if isinstance(prepared.get("pagination"), Mapping) else {}
    parsed = urllib.parse.urlparse(str(prepared.get("url") or ""))
    return {
        "profile_version": "cloud-api-request-acquisition-v1",
        "service": text_value(prepared.get("service") or "cloud-api"),
        "method": text_value(prepared.get("method") or "GET"),
        "host_sha256": hashlib.sha256((parsed.netloc or "").encode("utf-8")).hexdigest() if parsed.netloc else "",
        "path_template": parsed.path or "/",
        "retry_max_attempts": int(retry.get("max_attempts") or DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS),
        "retry_backoff_seconds": float(retry.get("backoff_seconds") or DEFAULT_CLOUD_API_BACKOFF_SECONDS),
        "retry_statuses": list(retry.get("retry_statuses") or sorted(RETRYABLE_HTTP_STATUS)),
        "pagination_mode": text_value(pagination.get("mode") or "none"),
        "pagination_max_pages": int(pagination.get("max_pages") or 1),
        "next_link_field": text_value(pagination.get("next_link_field") or ""),
        "next_query_param": text_value(pagination.get("next_query_param") or ""),
        "delta_token_field": text_value(pagination.get("delta_token_field") or ""),
        "pagination_execution_status": "configured-for-execution"
        if pagination.get("implemented")
        else "declared-not-executed"
        if pagination.get("mode") not in {"", "none", None}
        else "not-configured",
        "bounded_response_size": DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
        "timeout_seconds": DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
        "provider_specific_oauth_flow": False,
        "required_before_report": [
            "validate endpoint schema, pagination, retry/backoff, and delta-token behavior with provider known-answer data",
            "compare response hashes and selected rows against provider-native export/admin views",
            "record API version, scopes, rate-limit behavior, and legal-hold context",
        ],
    }


def cloud_api_response_parser_manifest(
    row: Mapping[str, object],
    *,
    output_dir: Path,
    max_response_bytes: int,
    timeout_seconds: int,
) -> dict[str, object]:
    response_path = text_value(row.get("response_path") or "")
    response_sha256 = text_value(row.get("response_sha256") or "")
    response_size = int(row.get("response_size") or 0)
    acquisition_profile = (
        row.get("request_acquisition_profile")
        if isinstance(row.get("request_acquisition_profile"), Mapping)
        else {}
    )
    pagination_execution = (
        row.get("pagination_execution_profile")
        if isinstance(row.get("pagination_execution_profile"), Mapping)
        else {}
    )
    dry_run = bool(row.get("dry_run"))
    parsed_status = "dry-run-no-response" if dry_run else "response-captured" if response_sha256 else "response-missing"
    source_locator = {
        "viewer": "cloud-api-response-row",
        "source_path": response_path,
        "source_sha256": response_sha256,
        "row_key": f"cloud-api:{row.get('index', 0)}:{row.get('name', '')}",
        "byte_offset": 0,
        "byte_length": response_size,
        "open_hint": "Use the response_path sidecar for raw bytes; metadata intentionally keeps the body out of the report JSON.",
    }
    manifest: dict[str, object] = {
        "manifest_version": "cloud-api-response-parser-manifest-v1",
        "item_number": 40,
        "batch_id": "commercial-uplift-036-040",
        "request_index": int(row.get("index") or 0),
        "request_name": text_value(row.get("name") or ""),
        "service": text_value(row.get("service") or ""),
        "method": text_value(row.get("method") or ""),
        "url_sha256": text_value(row.get("url_sha256") or ""),
        "status": int(row.get("status") or 0) if str(row.get("status") or "").isdigit() else 0,
        "content_type": text_value(row.get("content_type") or ""),
        "response_path": response_path,
        "response_sha256": response_sha256,
        "response_size": response_size,
        "truncated": bool(row.get("truncated")),
        "dry_run": dry_run,
        "parsed_status": parsed_status,
        "source_viewer_locator": source_locator,
        "row_citation": {
            "citation_id": f"cloud-api-response-{int(row.get('index') or 0):03d}",
            "source_sha256": response_sha256,
            "url_sha256": text_value(row.get("url_sha256") or ""),
            "status": int(row.get("status") or 0) if str(row.get("status") or "").isdigit() else 0,
            "response_path": response_path,
            "parser_version": "cloud-api-response-parser-manifest-v1",
        },
        "parser_tracks": {
            "manifest_driven_request": True,
            "bounded_response_size": True,
            "credential_values_redacted": True,
            "body_kept_in_sidecar": True,
            "pagination_declared": text_value(acquisition_profile.get("pagination_mode") or "none")
            not in {"", "none"},
            "pagination_executed": bool(pagination_execution.get("executed")),
            "delta_collection_executed": bool(pagination_execution.get("delta_token_sha256s")),
            "provider_specific_oauth_flow": CLOUD_API_NATIVE_CAPABILITIES["provider_specific_oauth_flow"],
            "provider_native_diff_attached": False,
            "legal_hold_record_attached": False,
        },
        "large_data_controls": {
            "max_response_bytes": max_response_bytes,
            "timeout_seconds": timeout_seconds,
            "pagination_page_count": int(pagination_execution.get("page_count") or 0),
            "pagination_sidecar_count": int(pagination_execution.get("page_sidecar_count") or 0),
            "pagination_raw_tokens_serialized": bool(pagination_execution.get("raw_tokens_serialized")),
            "raw_body_serialized_in_metadata": False,
            "metadata_collapsed_by_default": True,
            "safe_preview_requires_source_viewer": True,
        },
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "request-row-citation-emitted": True,
                "source-viewer-locator-emitted": True,
                "response-body-sidecar-boundary": True,
                "response-hash-present-or-dry-run": bool(response_sha256) or dry_run,
                "pagination-execution-profile-emitted": bool(pagination_execution),
                "pagination-page-sidecars-hashed": bool(pagination_execution.get("response_sha256s")),
            }.items()
            if passed
        ],
        "failed_validation_check_ids": [
            check
            for check, failed in {
                "provider-native-response-diff": True,
                "pagination-delta-execution": text_value(acquisition_profile.get("pagination_mode") or "none")
                not in {"", "none"}
                and not bool(pagination_execution.get("executed")),
                "provider-oauth-consent-record": True,
                "legal-hold-record": True,
            }.items()
            if failed
        ],
        "ready_for_court_report": False,
        "commercial_blockers": [
            CLOUD_API_TRUSTED_DIFF_BLOCKER,
            "provider-oauth-consent-record-required",
            "pagination-delta-execution-validation-required",
            "legal-hold-record-required",
        ],
    }
    manifest["manifest_sha256"] = stable_cloud_api_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def cloud_api_acquisition_manifest(
    *,
    manifest_path: Path,
    output_dir: Path,
    responses_dir: Path,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    requests: Iterable[Mapping[str, object]],
    provider_scope_profile: Mapping[str, object],
    collection_strategy_profile: Mapping[str, object],
) -> dict[str, object]:
    request_rows = list(requests)
    request_locators = []
    response_manifest_hashes = []
    for row in request_rows[:1000]:
        acquisition_profile = (
            row.get("request_acquisition_profile")
            if isinstance(row.get("request_acquisition_profile"), Mapping)
            else {}
        )
        response_manifest = (
            row.get("cloud_api_response_parser_manifest")
            if isinstance(row.get("cloud_api_response_parser_manifest"), Mapping)
            else {}
        )
        pagination_execution = (
            row.get("pagination_execution_profile")
            if isinstance(row.get("pagination_execution_profile"), Mapping)
            else {}
        )
        if response_manifest.get("manifest_sha256"):
            response_manifest_hashes.append(text_value(response_manifest.get("manifest_sha256") or ""))
        request_locators.append(
            {
                "index": int(row.get("index") or 0),
                "name": text_value(row.get("name") or ""),
                "service": text_value(row.get("service") or ""),
                "method": text_value(row.get("method") or ""),
                "url_sha256": text_value(row.get("url_sha256") or ""),
                "response_path": text_value(row.get("response_path") or ""),
                "response_sha256": text_value(row.get("response_sha256") or ""),
                "status": int(row.get("status") or 0) if str(row.get("status") or "").isdigit() else 0,
                "error": text_value(row.get("error") or ""),
                "attempt_count": int(row.get("attempt_count") or 0),
                "pagination_mode": text_value(acquisition_profile.get("pagination_mode") or ""),
                "pagination_executed": bool(pagination_execution.get("executed")),
                "pagination_page_count": int(pagination_execution.get("page_count") or 0),
                "pagination_profile_sha256": text_value(pagination_execution.get("profile_sha256") or ""),
                "retry_max_attempts": int(acquisition_profile.get("retry_max_attempts") or 0),
                "response_parser_manifest_sha256": text_value(response_manifest.get("manifest_sha256") or ""),
                "source_viewer": text_value(
                    response_manifest.get("source_viewer_locator", {}).get("viewer")
                    if isinstance(response_manifest.get("source_viewer_locator"), Mapping)
                    else ""
                ),
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "cloud-api-acquisition-manifest-v1",
        "item_number": 56,
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "manifest_path": str(manifest_path.resolve()),
        "manifest_sha256_input": compute_sha256(manifest_path),
        "output_dir": str(output_dir.resolve()),
        "responses_dir": str(responses_dir.resolve()),
        "dry_run": bool(summary.get("dry_run")),
        "request_count": int(summary.get("request_count") or 0),
        "collected_count": int(summary.get("collected_count") or 0),
        "error_count": int(summary.get("error_count") or 0),
        "skipped_count": int(summary.get("skipped_count") or 0),
        "request_locator_count": len(request_locators),
        "request_locators": request_locators,
        "response_parser_manifest_count": len(response_manifest_hashes),
        "response_parser_manifest_hashes": response_manifest_hashes[:1000],
        "provider_scope_profile": dict(provider_scope_profile),
        "collection_strategy_profile_hash": stable_cloud_api_json_sha256(collection_strategy_profile),
        "credential_boundary": {
            "credential_storage": text_value(credential_handling.get("credential_storage") or ""),
            "headers_redacted": bool(credential_handling.get("headers_redacted")),
            "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
            "raw_secret_reveal_allowed": bool(credential_handling.get("raw_secret_reveal_allowed")),
            "secure_token_vault_integrated": bool(credential_handling.get("secure_token_vault_integrated")),
            "controlled_reveal_policy": text_value(
                credential_handling.get("controlled_reveal_policy") or "disabled-by-default"
            ),
        },
        "large_data_controls": {
            "request_locator_cap": 1000,
            "request_locators_truncated": len(request_rows) > 1000,
            "max_response_bytes": DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
            "timeout_seconds": DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
            "response_values_redacted_by_default": True,
            "raw_tokens_never_serialized": True,
        },
        "commercial_blockers": [
            "provider-oauth-device-flow-required",
            "provider-scope-and-consent-proof-required",
            "pagination-delta-execution-validation-required",
            "provider-api-known-answer-diff-required",
            "enterprise-token-vault-required-for-multi-user",
        ],
        "validation_status": "implemented-usable-validation-required",
    }
    manifest["manifest_sha256"] = stable_cloud_api_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest
