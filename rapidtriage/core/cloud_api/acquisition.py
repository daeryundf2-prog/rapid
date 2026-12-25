"""Provider scope and request settings of a collection."""

from __future__ import annotations

import hashlib
import urllib.request
from collections.abc import Mapping

from .constants import (
    DEFAULT_CLOUD_API_BACKOFF_SECONDS,
    DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
    DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS,
    DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
    RETRYABLE_HTTP_STATUS,
)
from .values import mapping_field, text_value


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
        "account_or_tenant_sha256": hashlib.sha256(account.encode("utf-8", "surrogatepass")).hexdigest() if account else "",
        "scope_count": len(scope_values),
        "scope_hashes": [hashlib.sha256(scope.encode("utf-8", "surrogatepass")).hexdigest() for scope in scope_values],
        "scope_inventory_captured": bool(scope_values),
        "legal_authority_record_present": bool(legal_authority),
        "provider_export_manifest_present": bool(export_manifest),
        "provider_scope_discovery_status": "manifest-declared" if scope_values else "not-captured",
    }


def cloud_api_request_acquisition_profile(prepared: Mapping[str, object]) -> dict[str, object]:
    retry = mapping_field(prepared, "retry")
    pagination = mapping_field(prepared, "pagination")
    parsed = urllib.parse.urlparse(str(prepared.get("url") or ""))
    return {
        "profile_version": "cloud-api-request-acquisition-v1",
        "service": text_value(prepared.get("service") or "cloud-api"),
        "method": text_value(prepared.get("method") or "GET"),
        "host_sha256": hashlib.sha256((parsed.netloc or "").encode("utf-8", "surrogatepass")).hexdigest() if parsed.netloc else "",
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
    }


