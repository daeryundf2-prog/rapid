"""URL hop checks and credential scoping of HTTP requests."""

from __future__ import annotations

import urllib.request
from collections.abc import Mapping

from ...artifacts.url_redaction import redact_url
from .constants import LOOPBACK_HOSTNAMES, NON_SENSITIVE_HEADER_NAMES, REDACTED_VALUE


class CloudApiCollectionError(ValueError):
    """Raised when a cloud API collection manifest or request is unsafe/invalid."""


def url_origin(url: str) -> tuple[str, str]:
    """Scheme and ``host:port`` (the scheme's own port when none is written)."""
    parsed = urllib.parse.urlparse(str(url))
    scheme = parsed.scheme.lower()
    return scheme, f"{parsed.hostname}:{parsed.port or {'https': 443, 'http': 80}.get(scheme)}"


def is_sensitive_header(name: object) -> bool:
    """Every header outside the small content-negotiation allowlist may carry a credential."""
    return str(name).lower() not in NON_SENSITIVE_HEADER_NAMES


def strip_credential_headers(headers: Mapping[str, object]) -> dict[str, str]:
    """Remove credential-bearing headers before cross-origin hops."""
    return {
        str(key): str(value)
        for key, value in dict(headers).items()
        if not is_sensitive_header(key)
    }


def validate_hop_url(next_url: str, *, current_url: str, allow_insecure_http: bool) -> None:
    """Validate one redirect/pagination hop: absolute URL plus no HTTPS downgrade.

    A downgrade is only tolerated for a loopback target when the operator
    explicitly passed --allow-insecure-http.
    """
    validate_url(next_url, allow_insecure_http=allow_insecure_http)
    current_scheme = urllib.parse.urlparse(str(current_url)).scheme.lower()
    next_parsed = urllib.parse.urlparse(next_url)
    if (
        current_scheme == "https"
        and next_parsed.scheme.lower() == "http"
        and not (allow_insecure_http and (next_parsed.hostname or "") in LOOPBACK_HOSTNAMES)
    ):
        raise CloudApiCollectionError(
            f"refusing HTTPS-to-HTTP downgrade during collection hop: {redact_url(next_url, placeholder=REDACTED_VALUE)} "
            "(a plain-HTTP loopback hop requires --allow-insecure-http)"
        )


def refuse_body_to_other_origin(next_url: str, *, origin: tuple[str, str]) -> None:
    """A request body holds account names, search terms or keys of the case: it goes to the declared server only."""
    if url_origin(next_url) != origin:
        raise CloudApiCollectionError(
            "refusing to send the request body to another server than the manifest names: "
            f"{redact_url(next_url, placeholder=REDACTED_VALUE)}"
        )


def hop_failure(exc: ValueError) -> dict[str, str]:
    """``error`` / ``reason`` of an address that was refused, or that cannot be requested at all."""
    return {
        "error": "refused-hop" if isinstance(exc, CloudApiCollectionError) else "invalid-url",
        "reason": str(redact_url(str(exc), placeholder=REDACTED_VALUE)),
    }


class CredentialScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Scope credential headers to the request origin and reject HTTPS downgrades."""

    def __init__(self, *, allow_insecure_http: bool = False) -> None:
        super().__init__()
        self._allow_insecure_http = allow_insecure_http

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_request = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_request is None:
            return None
        validate_hop_url(
            new_request.full_url,
            current_url=req.full_url,
            allow_insecure_http=self._allow_insecure_http,
        )
        if url_origin(new_request.full_url) != url_origin(req.full_url):
            for name in list(new_request.headers):
                if is_sensitive_header(name):
                    del new_request.headers[name]
        return new_request


def validate_url(url: str, *, allow_insecure_http: bool) -> None:
    try:
        parsed = urllib.parse.urlparse(url)
        absolute = parsed.scheme in {"https", "http"} and bool(parsed.hostname) and parsed.port != 0
    except ValueError:
        absolute = False
    if not absolute:
        raise CloudApiCollectionError(
            f"cloud API URL must be absolute http(s): {redact_url(url, placeholder=REDACTED_VALUE)}"
        )
    if parsed.scheme == "https":
        return
    if allow_insecure_http or parsed.hostname in LOOPBACK_HOSTNAMES:
        return
    raise CloudApiCollectionError("cloud API collection refuses non-local HTTP unless --allow-insecure-http is set")


def redact_headers(headers: Mapping[str, object]) -> dict[str, str]:
    redacted = {}
    for key, value in headers.items():
        if is_sensitive_header(key):
            redacted[str(key)] = REDACTED_VALUE
        else:
            redacted[str(key)] = str(value)
    return redacted
