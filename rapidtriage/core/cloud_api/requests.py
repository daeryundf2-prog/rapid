"""Manifest loading, request preparation and bounded execution."""

from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import json
import os
import re
import time
import urllib.request
from collections.abc import Mapping
from pathlib import Path

from ...artifacts.url_redaction import redact_url
from ..audit import compute_sha256
from .acquisition import (
    cloud_api_request_acquisition_profile,
    cloud_api_response_parser_manifest,
)
from .constants import (
    ALLOWED_METHODS,
    DEFAULT_CLOUD_API_BACKOFF_SECONDS,
    DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS,
    REDACTED_VALUE,
    RETRYABLE_HTTP_STATUS,
)
from .credentials import request_credential_handling
from .pagination import (
    append_pagination_page,
    cloud_api_page_metadata,
    finalize_pagination_execution_profile,
    new_pagination_execution_profile,
    normalize_pagination_config,
    record_pagination_cursor,
    resolve_next_page,
)
from .transport import (
    CloudApiCollectionError,
    CredentialScopedRedirectHandler,
    hop_failure,
    redact_headers,
    refuse_body_to_other_origin,
    strip_credential_headers,
    url_origin,
    validate_url,
)
from .values import mapping_field, text_value


def load_manifest(path: Path) -> Mapping[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CloudApiCollectionError(f"cannot read cloud API manifest: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise CloudApiCollectionError("cloud API manifest must be a JSON object")
    return payload


def prepare_request(
    request_def: Mapping[str, object],
    *,
    default_bearer_token_env: str,
    allow_insecure_http: bool,
) -> dict[str, object]:
    name = text_value(request_def.get("name") or request_def.get("id") or "cloud-api")
    service = text_value(request_def.get("service") or "cloud-api")
    method = text_value(request_def.get("method") or "GET").upper()
    if method not in ALLOWED_METHODS:
        raise CloudApiCollectionError(f"unsupported cloud API method for {name}: {method}")
    url = text_value(request_def.get("url"))
    validate_url(url, allow_insecure_http=allow_insecure_http)
    headers = normalize_headers(request_def.get("headers"))
    bearer_env = text_value(request_def.get("bearer_token_env") or default_bearer_token_env)
    bearer_token = os.environ.get(bearer_env, "")
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    body = request_def.get("body")
    if body not in (None, "") and not isinstance(body, (str, bytes, Mapping, list)):
        raise CloudApiCollectionError(f"unsupported request body for {name}")
    # WHY: encode_body writes a mapping/list as JSON bytes; without this header urllib labels them
    # x-www-form-urlencoded and JSON APIs refuse the request, so no evidence is collected.
    if isinstance(body, (Mapping, list)) and not any(key.lower() == "content-type" for key in headers):
        headers["Content-Type"] = "application/json"
    retry_config = normalize_retry_config(request_def.get("retry"))
    pagination_config = normalize_pagination_config(request_def.get("pagination"))
    return {
        "name": name,
        "service": service,
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "bearer_token_env": bearer_env if bearer_token else "",
        "retry": retry_config,
        "pagination": pagination_config,
        "allow_insecure_http": bool(allow_insecure_http),
    }


def redirected_response(page_result: Mapping[str, object], *, requested_url: str) -> dict[str, object]:
    """Where a redirected page really came from."""
    final_url = str(page_result["final_url"])
    return {
        "page": page_result["page"],
        "requested_url_sha256": hashlib.sha256(requested_url.encode("utf-8", "surrogatepass")).hexdigest(),
        "final_url": redact_url(final_url, placeholder=REDACTED_VALUE),
        "final_url_sha256": hashlib.sha256(final_url.encode("utf-8", "surrogatepass")).hexdigest(),
        "cross_origin": url_origin(final_url) != url_origin(requested_url),
    }


def is_unrequested_html(content_type: object, headers: Mapping[str, object]) -> bool:
    """An HTML page (a sign-in form) where the request asked for something else."""
    accept = " ".join(str(value) for name, value in headers.items() if str(name).lower() == "accept")
    return "html" in str(content_type).lower() and not any(kind in accept.lower() for kind in ("html", "*/*"))


def execute_request(
    *,
    index: int,
    prepared: Mapping[str, object],
    responses_dir: Path,
    timeout_seconds: int,
    max_response_bytes: int,
) -> dict[str, object]:
    request_body = encode_body(prepared.get("body"))
    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    row: dict[str, object] = {
        "index": index,
        "name": prepared["name"],
        "service": prepared["service"],
        "method": prepared["method"],
        "url": redact_url(str(prepared["url"]), placeholder=REDACTED_VALUE),
        "url_sha256": hashlib.sha256(str(prepared["url"]).encode("utf-8", "surrogatepass")).hexdigest(),
        "started_at": started_at,
        "request_headers": redact_headers(dict(prepared["headers"])),
        "credential_handling": request_credential_handling(prepared),
        "request_acquisition_profile": cloud_api_request_acquisition_profile(prepared),
    }
    retry = mapping_field(prepared, "retry")
    max_attempts = int(retry.get("max_attempts") or DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS)
    retry_statuses = {int(status) for status in retry.get("retry_statuses", []) or []}
    backoff_seconds = float(retry.get("backoff_seconds") or 0)
    attempts: list[dict[str, object]] = []
    pagination = mapping_field(prepared, "pagination")
    pagination_profile = new_pagination_execution_profile(pagination)
    original_url = str(prepared["url"])
    original_origin = url_origin(original_url)
    current_url = original_url
    seen_url_hashes = {hashlib.sha256(current_url.encode("utf-8", "surrogatepass")).hexdigest()}
    page_limit = int(pagination.get("max_pages") or 1) if pagination.get("mode") not in {"", "none", None} else 1
    redirected: list[dict[str, object]] = []
    row["redirected_responses"] = redirected
    for page_number in range(1, page_limit + 1):
        page_headers = dict(prepared["headers"])
        if url_origin(current_url) != original_origin:
            page_headers = strip_credential_headers(page_headers)
            pagination_profile["cross_origin_hop_count"] = int(
                pagination_profile.get("cross_origin_hop_count") or 0
            ) + 1
            pagination_profile["credential_headers_stripped_cross_origin"] = True
        page_result = fetch_cloud_api_page(
            index=index,
            name=str(prepared["name"]),
            method=str(prepared["method"]),
            url=current_url,
            headers=page_headers,
            allow_insecure_http=bool(prepared.get("allow_insecure_http")),
            request_body=request_body,
            responses_dir=responses_dir,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
            max_attempts=max_attempts,
            retry_statuses=retry_statuses,
            backoff_seconds=backoff_seconds,
            page_number=page_number,
        )
        attempts.extend(page_result["attempts"])
        if page_result.get("error"):
            row.update(
                {
                    "error": page_result["error"],
                    "status": page_result.get("status", row.get("status", 0)),
                    "reason": page_result.get("reason", ""),
                    "completed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                }
            )
            pagination_profile["status"] = "page-error" if page_number > 1 else "initial-request-error"
            break

        page_metadata = cloud_api_page_metadata(page_result)
        append_pagination_page(pagination_profile, page_metadata)
        if page_number == 1:
            row.update(
                {
                    "status": page_result["status"],
                    "reason": page_result["reason"],
                    "content_type": page_result["content_type"],
                    "response_path": page_result["response_path"],
                    "response_size": page_result["response_size"],
                    "response_sha256": page_result["response_sha256"],
                    "truncated": page_result["truncated"],
                    "completed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                }
            )

        if page_result["final_url"]:
            redirected.append(redirected_response(page_result, requested_url=current_url))
            if is_unrequested_html(page_result["content_type"], page_headers):
                row.update({
                    "error": "redirected-to-html",
                    "reason": f"page {page_number} was redirected and answered with an HTML page, which is not API data",
                })
                pagination_profile["status"] = "stopped-redirected-to-html"
                break
        try:
            next_profile = resolve_next_page(
                content=page_result["content"],
                content_type=str(page_result["content_type"]),
                pagination=pagination,
                current_url=current_url,
                allow_insecure_http=bool(prepared.get("allow_insecure_http")),
            )
            next_url = str(next_profile.get("next_url") or "")
            if next_url and request_body is not None:
                refuse_body_to_other_origin(next_url, origin=original_origin)
        except ValueError as exc:
            row.update(hop_failure(exc))
            pagination_profile["status"] = "stopped-refused-hop"
            break
        record_pagination_cursor(pagination_profile, next_profile)
        if not next_url:
            if page_result["truncated"]:
                pagination_profile["status"] = "stopped-truncated-page"
            elif next_profile.get("unreadable_page"):
                pagination_profile["status"] = "stopped-unreadable-page"
            else:
                pagination_profile["status"] = "complete"
            break
        next_url_hash = hashlib.sha256(next_url.encode("utf-8", "surrogatepass")).hexdigest()
        if next_url_hash in seen_url_hashes:
            pagination_profile["repeated_next_url_detected"] = True
            pagination_profile["status"] = "stopped-repeated-next-url"
            break
        if page_number >= page_limit:
            pagination_profile["max_pages_reached"] = True
            pagination_profile["status"] = "max-pages-reached"
            break
        seen_url_hashes.add(next_url_hash)
        current_url = next_url
    row["attempts"] = attempts
    row["attempt_count"] = len(attempts)
    finalize_pagination_execution_profile(pagination_profile)
    row["pagination_execution_profile"] = pagination_profile
    row["cloud_api_response_parser_manifest"] = cloud_api_response_parser_manifest(
        row,
        output_dir=responses_dir.parent,
        max_response_bytes=max_response_bytes,
        timeout_seconds=timeout_seconds,
    )
    return row


def fetch_cloud_api_page(
    *,
    index: int,
    name: str,
    method: str,
    url: str,
    headers: Mapping[str, object],
    request_body: bytes | None,
    responses_dir: Path,
    timeout_seconds: int,
    max_response_bytes: int,
    max_attempts: int,
    retry_statuses: set[int],
    backoff_seconds: float,
    page_number: int,
    allow_insecure_http: bool = False,
) -> dict[str, object]:
    attempts: list[dict[str, object]] = []
    opener = urllib.request.build_opener(
        CredentialScopedRedirectHandler(allow_insecure_http=allow_insecure_http)
    )
    for attempt in range(1, max_attempts + 1):
        request = urllib.request.Request(
            url,
            data=request_body,
            headers={str(key): str(value) for key, value in dict(headers).items()},
            method=method,
        )
        try:
            with opener.open(request, timeout=timeout_seconds) as response:
                content = response.read(max_response_bytes + 1)
                # WHY: read(n) returns a body shorter than its Content-Length as if it were whole; the evidence is cut (RFC 9112 s8).
                if len(content) <= max_response_bytes and response.length:
                    raise http.client.IncompleteRead(content, response.length)
                truncated = len(content) > max_response_bytes
                if truncated:
                    content = content[:max_response_bytes]
                output_path = response_path_for(
                    responses_dir,
                    index,
                    name,
                    response.headers.get("Content-Type", ""),
                    page_number=page_number,
                )
                output_path.write_bytes(content)
                attempts.append(
                    {
                        "page": page_number,
                        "attempt": attempt,
                        "status": int(response.status),
                        "retryable": False,
                    }
                )
                return {
                    "page": page_number,
                    "status": int(response.status),
                    "reason": response.reason,
                    "content_type": response.headers.get("Content-Type", ""),
                    "response_path": str(output_path.resolve()),
                    "response_size": len(content),
                    "response_sha256": compute_sha256(output_path),
                    "truncated": truncated,
                    "content": content,
                    "final_url": response.geturl() if response.geturl() != request.full_url else "",
                    "attempts": attempts,
                }
        except urllib.error.HTTPError as exc:
            retryable = exc.code in retry_statuses and attempt < max_attempts
            attempts.append(
                {
                    "page": page_number,
                    "attempt": attempt,
                    "error": "http-error",
                    "status": exc.code,
                    "retryable": retryable,
                }
            )
            if not retryable:
                return {
                    "page": page_number,
                    "error": "http-error",
                    "status": exc.code,
                    "reason": exc.reason,
                    "attempts": attempts,
                }
        except (OSError, http.client.HTTPException) as exc:
            is_url_error = isinstance(exc, urllib.error.URLError)
            error = "url-error" if is_url_error else "io-error"
            reason = str(exc.reason if is_url_error else exc)
            retryable = attempt < max_attempts
            attempts.append(
                {
                    "page": page_number,
                    "attempt": attempt,
                    "error": error,
                    "reason": reason,
                    "retryable": retryable,
                }
            )
            if not retryable:
                return {
                    "page": page_number,
                    "error": error,
                    "reason": reason,
                    "attempts": attempts,
                }
        except ValueError as exc:
            refused = isinstance(exc, CloudApiCollectionError)
            failure = {"error": "http-error", "reason": f"redirect not followed: {exc}"} if refused else hop_failure(exc)
            attempts.append({"page": page_number, "attempt": attempt, **failure, "retryable": False})
            return {"page": page_number, **failure, "attempts": attempts}
        if attempt < max_attempts and backoff_seconds:
            time.sleep(backoff_seconds)
    return {"page": page_number, "error": "unknown-error", "attempts": attempts}


def normalize_headers(value: object) -> dict[str, str]:
    if value in (None, ""):
        return {"Accept": "application/json"}
    if not isinstance(value, Mapping):
        raise CloudApiCollectionError("request headers must be a JSON object")
    headers = {str(key): str(item) for key, item in value.items()}
    headers.setdefault("Accept", "application/json")
    return headers


def normalize_retry_config(value: object) -> dict[str, object]:
    if value in (None, ""):
        return {
            "max_attempts": DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS,
            "backoff_seconds": DEFAULT_CLOUD_API_BACKOFF_SECONDS,
            "retry_statuses": sorted(RETRYABLE_HTTP_STATUS),
        }
    if not isinstance(value, Mapping):
        raise CloudApiCollectionError("request retry must be a JSON object")
    max_attempts = int(value.get("max_attempts") or value.get("attempts") or DEFAULT_CLOUD_API_MAX_RETRY_ATTEMPTS)
    backoff_seconds = float(value.get("backoff_seconds") or value.get("backoff") or DEFAULT_CLOUD_API_BACKOFF_SECONDS)
    if max_attempts < 1 or max_attempts > 5:
        raise CloudApiCollectionError("request retry.max_attempts must be between 1 and 5")
    if backoff_seconds < 0 or backoff_seconds > 30:
        raise CloudApiCollectionError("request retry.backoff_seconds must be between 0 and 30")
    statuses = value.get("retry_statuses") or value.get("statuses") or sorted(RETRYABLE_HTTP_STATUS)
    if not isinstance(statuses, list):
        raise CloudApiCollectionError("request retry.statuses must be a list")
    retry_statuses = sorted({int(status) for status in statuses})
    return {"max_attempts": max_attempts, "backoff_seconds": backoff_seconds, "retry_statuses": retry_statuses}


def encode_body(value: object) -> bytes | None:
    if value in (None, ""):
        return None
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", "surrogatepass")
    return json.dumps(value, ensure_ascii=False).encode("utf-8", "backslashreplace")


def response_path_for(
    responses_dir: Path,
    index: int,
    name: str,
    content_type: str,
    *,
    page_number: int = 1,
) -> Path:
    suffix = ".json" if "json" in content_type.lower() else ".bin"
    page_suffix = "" if page_number <= 1 else f"-page-{page_number:03d}"
    return responses_dir / f"{index:03d}-{safe_name(name)}{page_suffix}{suffix}"


def safe_name(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip()).strip("-")
    return safe[:80] or "cloud-api"
