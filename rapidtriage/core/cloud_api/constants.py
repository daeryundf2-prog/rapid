"""Cloud API collection defaults, trusted tools and validation wording."""

from __future__ import annotations

DEFAULT_CLOUD_BEARER_TOKEN_ENV = "RAPIDTRIAGE_CLOUD_BEARER_TOKEN"
DEFAULT_CLOUD_API_TIMEOUT_SECONDS = 30
DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES = 50 * 1024 * 1024
DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS = 1
DEFAULT_CLOUD_API_BACKOFF_SECONDS = 0.0
FUNCTIONAL_EXPANSION_BATCH_ID = "commercial-uplift-056-060"
ALLOWED_METHODS = {"GET", "POST"}
RETRYABLE_HTTP_STATUS = {408, 425, 429, 500, 502, 503, 504}
CLOUD_API_NATIVE_CAPABILITIES = {
    "manifest_driven_https_requests": True,
    "dry_run_validation": True,
    "redacted_credential_handling": True,
    "response_hashing": True,
    "bounded_response_size": True,
    "bounded_pagination_execution": True,
    "provider_specific_oauth_flow": False,
    "provider_scope_discovery": False,
    "incremental_delta_collection": False,
    "legal_hold_export_workflow": False,
    "known_answer_cloud_api_corpus": False,
}
CLOUD_API_REPORT_GRADE_BLOCKERS = [
    "provider-specific-oauth-flow-not-implemented",
    "provider-scope-discovery-and-consent-capture-not-implemented",
    "incremental-delta-collection-not-implemented",
    "legal-hold-export-workflow-not-implemented",
    "known-answer-cloud-api-corpus-required",
]
CLOUD_API_REPORT_GRADE_VALIDATION_PLAN_VERSION = "cloud-api-report-grade-validation-plan-v1"
CLOUD_API_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "cloud-api-provider-oauth-device-flow-required",
    "cloud-api-provider-scope-consent-legal-authority-required",
    "cloud-api-original-manifest-hash-required",
    "cloud-api-response-hash-and-sidecar-required",
    "cloud-api-pagination-delta-execution-required",
    "cloud-api-retry-throttle-backoff-validation-required",
    "cloud-api-provider-native-response-diff-required",
    "cloud-api-legal-hold-export-package-required",
    "cloud-api-provider-schema-version-tracking-required",
    "independent-cloud-api-acquisition-review-required",
]
CLOUD_API_TRUSTED_DIFF_BLOCKER = "cloud-api-provider-response-diff-required"
CLOUD_API_TRUSTED_DIFF_TOOLS = {
    "provider-native-export",
    "provider-admin-console",
    "provider-api-known-answer",
    "google-provider-api",
    "microsoft-graph-api",
    "apple-provider-export",
    "purview-ediscovery-export",
}
CLOUD_CREDENTIAL_SECURITY_BLOCKERS = [
    "provider-oauth-consent-record-not-captured",
    "provider-scope-inventory-not-captured",
    "secure-token-vault-not-integrated",
    "token-rotation-and-revocation-audit-not-captured",
    "legal-authority-review-required-before-cloud-collection",
]
CLOUD_CREDENTIAL_REPORT_GRADE_VALIDATION_PLAN_VERSION = "cloud-credential-report-grade-validation-plan-v1"
CLOUD_CREDENTIAL_REPORT_GRADE_VALIDATION_BLOCKERS = [
    "cloud-credential-oauth-consent-record-required",
    "cloud-credential-provider-scope-inventory-required",
    "cloud-credential-legal-authority-record-required",
    "cloud-credential-enterprise-token-vault-required",
    "cloud-credential-token-rotation-revocation-audit-required",
    "cloud-credential-controlled-reveal-workflow-required",
    "cloud-credential-rbac-enforcement-required",
    "cloud-credential-authority-audit-diff-required",
    "cloud-credential-independent-review-required",
]
CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER = "cloud-credential-authority-audit-diff-required"
CLOUD_CREDENTIAL_TRUSTED_TOOLS = {
    "provider-oauth-consent-record",
    "provider-native-audit-log",
    "enterprise-vault-audit",
    "security-admin-signoff",
    "legal-authority-record",
}


NON_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "content-language",
        "content-type",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "if-unmodified-since",
        "pragma",
        "prefer",
        "user-agent",
    }
)
REDACTED_VALUE = "<REDACTED>"
LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})
