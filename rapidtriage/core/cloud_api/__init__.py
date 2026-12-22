"""Manifest-driven cloud API collection with redacted credentials and hashed responses."""

from __future__ import annotations

from .accuracy import (
    build_cloud_api_trusted_diff,
    build_cloud_credential_trusted_diff,
    cloud_api_core_accuracy_gates,
    cloud_credential_core_accuracy_gates,
)
from .collection import run_cloud_api_collection
from .constants import (
    DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
    DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
    DEFAULT_CLOUD_BEARER_TOKEN_ENV,
)
from .requests import fetch_cloud_api_page
from .transport import (
    CloudApiCollectionError,
    CredentialScopedRedirectHandler,
    redact_headers,
    strip_credential_headers,
    url_origin,
    validate_hop_url,
)

__all__ = [
    "DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES",
    "DEFAULT_CLOUD_API_TIMEOUT_SECONDS",
    "DEFAULT_CLOUD_BEARER_TOKEN_ENV",
    "CloudApiCollectionError",
    "CredentialScopedRedirectHandler",
    "build_cloud_api_trusted_diff",
    "build_cloud_credential_trusted_diff",
    "cloud_api_core_accuracy_gates",
    "cloud_credential_core_accuracy_gates",
    "fetch_cloud_api_page",
    "redact_headers",
    "run_cloud_api_collection",
    "strip_credential_headers",
    "url_origin",
    "validate_hop_url",
]
