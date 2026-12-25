"""Cloud API collection defaults and header rules."""

from __future__ import annotations

DEFAULT_CLOUD_BEARER_TOKEN_ENV = "RAPIDTRIAGE_CLOUD_BEARER_TOKEN"
DEFAULT_CLOUD_API_TIMEOUT_SECONDS = 30
DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES = 50 * 1024 * 1024
DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS = 1
DEFAULT_CLOUD_API_BACKOFF_SECONDS = 0.0
ALLOWED_METHODS = {"GET", "POST"}
RETRYABLE_HTTP_STATUS = {408, 425, 429, 500, 502, 503, 504}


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
