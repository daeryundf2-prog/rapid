"""Manifest-driven cloud API collection run."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from ...artifacts.url_redaction import redact_url
from ..audit import compute_sha256
from .acquisition import (
    cloud_api_provider_scope_profile,
    cloud_api_request_acquisition_profile,
)
from .constants import (
    DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
    DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
    DEFAULT_CLOUD_BEARER_TOKEN_ENV,
    REDACTED_VALUE,
)
from .credentials import request_credential_handling
from .pagination import cloud_api_pagination_summary
from .requests import execute_request, load_manifest, prepare_request
from .transport import CloudApiCollectionError, redact_headers


def dry_run_request_row(index: int, prepared: Mapping[str, object]) -> dict[str, object]:
    """Redacted row of a validated request that is not sent."""
    return {
        "index": index,
        "name": prepared["name"],
        "service": prepared["service"],
        "method": prepared["method"],
        "url": redact_url(str(prepared["url"]), placeholder=REDACTED_VALUE),
        "url_sha256": hashlib.sha256(str(prepared["url"]).encode("utf-8", "surrogatepass")).hexdigest(),
        "dry_run": True,
        "headers": redact_headers(prepared["headers"]),
        "credential_handling": request_credential_handling(prepared),
        "request_acquisition_profile": cloud_api_request_acquisition_profile(prepared),
    }


def collect_request_rows(
    requests: list[object],
    *,
    responses_dir: Path,
    bearer_token_env: str,
    timeout_seconds: int,
    max_response_bytes: int,
    allow_insecure_http: bool,
    dry_run: bool,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """``(collected, skipped)`` rows of the manifest requests, in manifest order.

    Every request is checked before the first one is sent: a manifest error must not leave
    responses on disk without their record.
    """
    collected: list[dict[str, object]] = []
    skipped: list[dict[str, object]] = []
    accepted: list[tuple[int, dict[str, object]]] = []
    for index, request_def in enumerate(requests, start=1):
        if not isinstance(request_def, Mapping):
            skipped.append({"index": index, "reason": "request is not an object"})
            continue
        prepared = prepare_request(
            request_def,
            default_bearer_token_env=bearer_token_env,
            allow_insecure_http=allow_insecure_http,
        )
        accepted.append((index, prepared))
    for index, prepared in accepted:
        if dry_run:
            collected.append(dry_run_request_row(index, prepared))
            continue
        row = execute_request(
            index=index,
            prepared=prepared,
            responses_dir=responses_dir,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )
        collected.append(row)
    return collected, skipped


def run_cloud_api_collection(
    manifest_path: Path,
    *,
    output_dir: Path,
    bearer_token_env: str = DEFAULT_CLOUD_BEARER_TOKEN_ENV,
    timeout_seconds: int = DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
    max_response_bytes: int = DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
    allow_insecure_http: bool = False,
    dry_run: bool = False,
) -> dict[str, object]:
    manifest = load_manifest(manifest_path)
    requests = manifest.get("requests")
    if not isinstance(requests, list) or not requests:
        raise CloudApiCollectionError("cloud API manifest must contain a non-empty 'requests' list")

    output_dir.mkdir(parents=True, exist_ok=True)
    responses_dir = output_dir / "responses"
    if not dry_run:
        if responses_dir.is_dir() and any(responses_dir.iterdir()):
            raise CloudApiCollectionError(
                f"{responses_dir} already holds responses of an earlier collection; choose a new --output-dir so that they are not mixed"
            )
        responses_dir.mkdir(parents=True, exist_ok=True)

    collected, skipped = collect_request_rows(
        requests,
        responses_dir=responses_dir,
        bearer_token_env=bearer_token_env,
        timeout_seconds=timeout_seconds,
        max_response_bytes=max_response_bytes,
        allow_insecure_http=allow_insecure_http,
        dry_run=dry_run,
    )

    summary = {
        "request_count": len(requests),
        "validated_count": len(collected) if dry_run else 0,
        "collected_count": 0 if dry_run else len([row for row in collected if not row.get("error")]),
        "error_count": len([row for row in collected if row.get("error")]),
        "skipped_count": len(skipped),
        "dry_run": dry_run,
    }
    summary.update(cloud_api_pagination_summary(collected))
    redirected = [entry for row in collected for entry in row.get("redirected_responses") or []]
    summary["redirected_response_count"] = len(redirected)
    summary["cross_origin_redirect_count"] = sum(1 for entry in redirected if entry["cross_origin"])
    provider_scope_profile = cloud_api_provider_scope_profile(manifest)
    summary["provider_scope_inventory_captured"] = bool(provider_scope_profile.get("scope_inventory_captured"))
    payload = {
        "command": "cloud-collect",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "manifest_path": str(manifest_path.resolve()),
        "manifest_sha256": compute_sha256(manifest_path),
        "output_dir": str(output_dir.resolve()),
        "responses_dir": str(responses_dir.resolve()),
        "summary": summary,
        "credential_handling": {
            "bearer_token_env": bearer_token_env,
            "credential_storage": "environment-variable-only",
            "sensitive_header_names": sorted(
                {name for row in collected for name in row["credential_handling"]["sensitive_header_names"]}
            ),
            "tokens_written_to_output": False,
            "headers_redacted": True,
            "legal_warning": "Use only with authorized cloud accounts/API scopes; do not paste tokens into manifests or reports.",
        },
        "cloud_api_provider_scope_profile": provider_scope_profile,
        "requests": collected,
        "skipped": skipped,
        "limitations": [
            "The responses cover the listed requests only; that every page, change (delta), deleted or retained object "
            "of the account was returned is not shown.",
        ],
        "import_guidance": "Run `rapidtriage artifacts OUTPUT_DIR/responses --kind cloud-export` to normalize supported JSON responses.",
    }
    output_path = output_dir / (
        "rapidtriage-cloud-collect.dry-run.json" if dry_run else "rapidtriage-cloud-collect.json"
    )
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", errors="backslashreplace")
    payload["output"] = str(output_path.resolve())
    return payload
