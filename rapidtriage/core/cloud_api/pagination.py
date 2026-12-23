"""Next-link pagination and its execution profile."""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Iterable, Mapping

from .transport import CloudApiCollectionError, validate_hop_url
from .values import hash_token, stable_cloud_api_json_sha256, text_value


def normalize_pagination_config(value: object) -> dict[str, object]:
    if value in (None, ""):
        return {
            "mode": "none",
            "max_pages": 1,
            "next_link_field": "",
            "next_query_param": "",
            "delta_token_field": "",
            "implemented": False,
        }
    if not isinstance(value, Mapping):
        raise CloudApiCollectionError("request pagination must be a JSON object")
    mode = text_value(value.get("mode") or "declared")
    max_pages = int(value.get("max_pages") or 1)
    if max_pages < 1 or max_pages > 1000:
        raise CloudApiCollectionError("request pagination.max_pages must be between 1 and 1000")
    return {
        "mode": mode,
        "max_pages": max_pages,
        "next_link_field": text_value(value.get("next_link_field") or value.get("nextLinkField") or ""),
        "next_query_param": text_value(
            value.get("next_query_param")
            or value.get("nextQueryParam")
            or value.get("page_token_param")
            or value.get("pageTokenParam")
            or value.get("next_link_field")
            or value.get("nextLinkField")
            or ""
        ),
        "delta_token_field": text_value(value.get("delta_token_field") or value.get("deltaTokenField") or ""),
        "implemented": mode in {"next_link_field"},
    }


def pagination_execution_profiles(requests: Iterable[Mapping[str, object]]) -> list[Mapping[str, object]]:
    return [
        profile for row in requests if isinstance(profile := row.get("pagination_execution_profile"), Mapping)
    ]


def cloud_api_pagination_summary(requests: Iterable[Mapping[str, object]]) -> dict[str, object]:
    profiles = pagination_execution_profiles(requests)
    return {
        "pagination_profile_count": len(profiles),
        "pagination_executed_count": sum(1 for profile in profiles if profile.get("executed")),
        "cloud_api_pagination_page_count": sum(int(profile.get("page_count") or 0) for profile in profiles),
        "cloud_api_pagination_delta_token_hash_count": sum(
            len(profile.get("delta_token_sha256s") or []) for profile in profiles
        ),
        "cloud_api_pagination_max_pages_reached_count": sum(
            1 for profile in profiles if profile.get("max_pages_reached")
        ),
    }


def new_pagination_execution_profile(pagination: Mapping[str, object]) -> dict[str, object]:
    mode = text_value(pagination.get("mode") or "none")
    return {
        "profile_version": "cloud-api-pagination-execution-v1",
        "mode": mode,
        "implemented_mode": mode in {"next_link_field"},
        "configured_max_pages": int(pagination.get("max_pages") or 1),
        "next_link_field": text_value(pagination.get("next_link_field") or ""),
        "next_query_param": text_value(pagination.get("next_query_param") or ""),
        "delta_token_field": text_value(pagination.get("delta_token_field") or ""),
        "executed": False,
        "status": "not-configured" if mode in {"", "none"} else "not-started",
        "page_count": 0,
        "page_sidecar_count": 0,
        "response_sha256s": [],
        "response_paths": [],
        "response_sizes": [],
        "status_codes": [],
        "next_token_sha256s": [],
        "delta_token_sha256s": [],
        "max_pages_reached": False,
        "repeated_next_url_detected": False,
        "cross_origin_hop_count": 0,
        "credential_headers_stripped_cross_origin": False,
        "truncation_seen": False,
        "raw_tokens_serialized": False,
        "commercial_gap_ids": ["#40"],
        "validation_status": "internal-execution-validation-required",
        "blockers": [
            "provider-native-pagination-known-answer-diff-required",
            "provider-delta-token-semantics-validation-required",
            "provider-rate-limit-throttle-validation-required",
        ],
    }


def cloud_api_page_metadata(page_result: Mapping[str, object]) -> dict[str, object]:
    return {
        "page": int(page_result.get("page") or 0),
        "status": int(page_result.get("status") or 0),
        "response_path": text_value(page_result.get("response_path") or ""),
        "response_sha256": text_value(page_result.get("response_sha256") or ""),
        "response_size": int(page_result.get("response_size") or 0),
        "truncated": bool(page_result.get("truncated")),
    }


def append_pagination_page(profile: dict[str, object], page_metadata: Mapping[str, object]) -> None:
    profile["page_count"] = int(profile.get("page_count") or 0) + 1
    profile["page_sidecar_count"] = int(profile.get("page_sidecar_count") or 0) + 1
    profile.setdefault("response_sha256s", []).append(text_value(page_metadata.get("response_sha256") or ""))
    profile.setdefault("response_paths", []).append(text_value(page_metadata.get("response_path") or ""))
    profile.setdefault("response_sizes", []).append(int(page_metadata.get("response_size") or 0))
    profile.setdefault("status_codes", []).append(int(page_metadata.get("status") or 0))
    if page_metadata.get("truncated"):
        profile["truncation_seen"] = True


def resolve_next_page(
    *,
    content: object,
    content_type: str,
    pagination: Mapping[str, object],
    current_url: str,
    allow_insecure_http: bool,
) -> dict[str, object]:
    mode = text_value(pagination.get("mode") or "none")
    payload = decode_json_response(content, content_type=content_type)
    delta_token = ""
    if isinstance(payload, Mapping):
        delta_field = text_value(pagination.get("delta_token_field") or "")
        if delta_field and payload.get(delta_field) not in (None, ""):
            delta_token = text_value(payload.get(delta_field))
    if mode != "next_link_field" or not isinstance(payload, Mapping):
        return {
            "next_url": "",
            "next_token_sha256": "",
            "delta_token_sha256": hash_token(delta_token),
            "unreadable_page": mode == "next_link_field" and payload is None and bool(content),
        }
    next_field = text_value(pagination.get("next_link_field") or "")
    next_value = text_value(payload.get(next_field) if next_field else "")
    if not next_value:
        return {
            "next_url": "",
            "next_token_sha256": "",
            "delta_token_sha256": hash_token(delta_token),
        }
    next_url = next_page_url_from_value(
        current_url=current_url,
        next_value=next_value,
        query_param=text_value(pagination.get("next_query_param") or next_field),
        field_name=next_field,
    )
    validate_hop_url(next_url, current_url=current_url, allow_insecure_http=allow_insecure_http)
    return {
        "next_url": next_url,
        "next_token_sha256": hash_token(next_value),
        "delta_token_sha256": hash_token(delta_token),
    }


def record_pagination_cursor(profile: dict[str, object], cursor_profile: Mapping[str, object]) -> None:
    next_hash = text_value(cursor_profile.get("next_token_sha256") or "")
    delta_hash = text_value(cursor_profile.get("delta_token_sha256") or "")
    if next_hash:
        profile.setdefault("next_token_sha256s", []).append(next_hash)
    if delta_hash:
        profile.setdefault("delta_token_sha256s", []).append(delta_hash)


def finalize_pagination_execution_profile(profile: dict[str, object]) -> None:
    mode = text_value(profile.get("mode") or "none")
    page_count = int(profile.get("page_count") or 0)
    profile["executed"] = mode not in {"", "none"} and bool(profile.get("implemented_mode")) and page_count > 0
    if mode not in {"", "none"} and not profile.get("implemented_mode"):
        profile["status"] = "unsupported-pagination-mode"
    elif mode not in {"", "none"} and profile.get("status") in {"not-started", "not-configured"}:
        profile["status"] = "complete" if page_count else "not-executed"
    profile["profile_sha256"] = stable_cloud_api_json_sha256(
        {key: value for key, value in profile.items() if key != "profile_sha256"}
    )


def decode_json_response(content: object, *, content_type: str) -> object:
    if "json" not in content_type.lower():
        return None
    data = content if isinstance(content, bytes) else b""
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def next_page_url_from_value(*, current_url: str, next_value: str, query_param: str, field_name: str = "") -> str:
    """The next page's URL from the value of the response field ``field_name``.

    An absolute URL is followed. A field named as a token, cursor or marker holds opaque text for ``query_param``; one
    named as a link or URL holds a reference relative to ``current_url``. A name that says neither (``next``) leaves the
    form of the value: a ``/``, ``./`` or ``../`` start is a reference, anything else a token.
    """
    parsed_next = urllib.parse.urlparse(next_value)
    if parsed_next.scheme and parsed_next.netloc:
        return next_value
    if re.search(r"token|cursor|marker", field_name, re.IGNORECASE):
        is_reference = False
    elif re.search(r"link|ur[li]|href", field_name, re.IGNORECASE):
        is_reference = True
    else:
        is_reference = next_value.startswith(("/", "./", "../"))
    if is_reference:
        return urllib.parse.urljoin(current_url, next_value)
    parsed = urllib.parse.urlparse(current_url)
    query_items = [
        (key, value)
        for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if key != query_param
    ]
    query_items.append((query_param, next_value))
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(query_items)))
