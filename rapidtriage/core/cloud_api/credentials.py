"""Which credentials a request used, without their values."""

from __future__ import annotations

from collections.abc import Mapping

from .transport import is_sensitive_header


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
        "legal_warning": "Credential-bearing requests are redacted in output. Confirm legal authority, API scopes, and token handling before collection.",
    }


