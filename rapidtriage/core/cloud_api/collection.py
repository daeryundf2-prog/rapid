"""Manifest-driven cloud API collection run."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from ...artifacts.url_redaction import redact_url
from ..audit import compute_sha256
from .accuracy import (
    cloud_api_core_accuracy_gates,
    cloud_credential_core_accuracy_gates,
)
from .acquisition import (
    cloud_api_acquisition_manifest,
    cloud_api_collection_strategy_profile,
    cloud_api_provider_scope_profile,
    cloud_api_request_acquisition_profile,
    cloud_api_response_parser_manifest,
)
from .constants import (
    CLOUD_API_NATIVE_CAPABILITIES,
    CLOUD_API_REPORT_GRADE_BLOCKERS,
    CLOUD_CREDENTIAL_SECURITY_BLOCKERS,
    DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
    DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
    DEFAULT_CLOUD_BEARER_TOKEN_ENV,
    REDACTED_VALUE,
)
from .credential_plan import cloud_credential_report_grade_validation_plan
from .credentials import (
    cloud_credential_authority_manifest,
    cloud_credential_authority_profile,
    cloud_credential_commercial_uplift_evidence,
    cloud_credential_security_assessment,
    cloud_credential_strategy_profile,
    request_credential_handling,
)
from .pagination import cloud_api_pagination_summary
from .requests import execute_request, load_manifest, prepare_request
from .review import (
    cloud_api_acquisition_functional_profile,
    cloud_api_analyst_review_profile,
    cloud_api_commercial_uplift_evidence,
    cloud_api_forensic_review,
    cloud_api_report_grade_assessment,
    cloud_api_validation_matrix,
)
from .transport import CloudApiCollectionError, redact_headers
from .validation_plan import cloud_api_report_grade_validation_plan


def dry_run_request_row(
    index: int,
    prepared: Mapping[str, object],
    *,
    output_dir: Path,
    max_response_bytes: int,
    timeout_seconds: int,
) -> dict[str, object]:
    """Redacted row of a validated request that is not sent."""
    row: dict[str, object] = {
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
    row["cloud_api_response_parser_manifest"] = cloud_api_response_parser_manifest(
        row,
        output_dir=output_dir,
        max_response_bytes=max_response_bytes,
        timeout_seconds=timeout_seconds,
    )
    return row


def collect_request_rows(
    requests: list[object],
    *,
    output_dir: Path,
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
            collected.append(
                dry_run_request_row(
                    index,
                    prepared,
                    output_dir=output_dir,
                    max_response_bytes=max_response_bytes,
                    timeout_seconds=timeout_seconds,
                )
            )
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


def collection_credential_handling(
    *,
    manifest: Mapping[str, object],
    manifest_path: Path,
    bearer_token_env: str,
    provider_scope_profile: Mapping[str, object],
    requests: list[dict[str, object]],
) -> dict[str, object]:
    """#41 credential storage boundary of the run with its authority, validation and review records."""
    credential_handling = {
        "bearer_token_env": bearer_token_env,
        "tokens_written_to_output": False,
        "headers_redacted": True,
        "credential_storage": "environment-variable-only",
        "commercial_gap_ids": ["#41"],
        "scope_capture_status": "not-captured",
        "controlled_reveal_policy": "disabled-by-default",
        "raw_secret_reveal_allowed": False,
        "secure_token_vault_integrated": False,
        "token_rotation_audit_present": False,
        "audit_required": True,
        "legal_warning": "Use only with authorized cloud accounts/API scopes; do not paste tokens into manifests or reports.",
    }
    credential_handling["credential_strategy_profile"] = cloud_credential_strategy_profile(credential_handling)
    credential_handling["credential_security_assessment"] = cloud_credential_security_assessment(credential_handling)
    credential_handling["credential_authority_manifest"] = cloud_credential_authority_manifest(
        manifest=manifest,
        manifest_path=manifest_path,
        provider_scope_profile=provider_scope_profile,
        credential_handling=credential_handling,
        requests=requests,
    )
    credential_handling["forensic_review"] = cloud_api_forensic_review(
        gap_id="#41",
        artifact_goal="Cloud token/credential handling, redaction, storage boundary, and audit readiness",
        primary_evidence=[
            f"credential_storage={credential_handling['credential_storage']}",
            f"headers_redacted={credential_handling['headers_redacted']}",
            f"tokens_written_to_output={credential_handling['tokens_written_to_output']}",
            f"secure_token_vault_integrated={credential_handling['secure_token_vault_integrated']}",
        ],
        report_grade_assessment=credential_handling["credential_security_assessment"],
        blockers=CLOUD_CREDENTIAL_SECURITY_BLOCKERS,
        caveats=[
            "Environment-variable token handling is safer than manifest tokens but is not an enterprise token vault.",
            "Provider OAuth consent, scopes, rotation, revocation, and legal authority must be recorded for report-grade use.",
        ],
    )
    credential_handling["credential_authority_profile"] = cloud_credential_authority_profile(
        credential_handling=credential_handling,
        provider_scope_profile=provider_scope_profile,
        requests=requests,
    )
    credential_report_grade_validation_plan = cloud_credential_report_grade_validation_plan(
        manifest_path=manifest_path,
        credential_handling=credential_handling,
        provider_scope_profile=provider_scope_profile,
        requests=requests,
    )
    credential_handling["credential_report_grade_validation_plan"] = credential_report_grade_validation_plan
    credential_handling["credential_report_grade_validation_plan_hash"] = credential_report_grade_validation_plan[
        "validation_plan_sha256"
    ]
    credential_handling["core_accuracy_gates"] = cloud_credential_core_accuracy_gates(
        manifest_path=manifest_path,
        credential_handling=credential_handling,
        requests=requests,
    )
    credential_handling["commercial_uplift_evidence"] = cloud_credential_commercial_uplift_evidence(
        manifest_path=manifest_path,
        credential_handling=credential_handling,
        requests=requests,
    )
    return credential_handling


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
        output_dir=output_dir,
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
    summary["provider_scope_profile_present"] = True
    summary["provider_scope_inventory_captured"] = bool(provider_scope_profile.get("scope_inventory_captured"))
    credential_handling = collection_credential_handling(
        manifest=manifest,
        manifest_path=manifest_path,
        bearer_token_env=bearer_token_env,
        provider_scope_profile=provider_scope_profile,
        requests=collected,
    )
    api_report_grade = cloud_api_report_grade_assessment()
    collection_strategy_profile = cloud_api_collection_strategy_profile(
        manifest_path=manifest_path,
        summary=summary,
        credential_handling=credential_handling,
        requests=collected,
        provider_scope_profile=provider_scope_profile,
    )
    acquisition_manifest = cloud_api_acquisition_manifest(
        manifest_path=manifest_path,
        output_dir=output_dir,
        responses_dir=responses_dir,
        summary=summary,
        credential_handling=credential_handling,
        requests=collected,
        provider_scope_profile=provider_scope_profile,
        collection_strategy_profile=collection_strategy_profile,
    )
    summary["cloud_api_acquisition_manifest_hash"] = acquisition_manifest["manifest_sha256"]
    summary["response_parser_manifest_count"] = acquisition_manifest["response_parser_manifest_count"]
    report_grade_validation_plan = cloud_api_report_grade_validation_plan(
        manifest_path=manifest_path,
        output_dir=output_dir,
        summary=summary,
        credential_handling=credential_handling,
        requests=collected,
        provider_scope_profile=provider_scope_profile,
        acquisition_manifest=acquisition_manifest,
        collection_strategy_profile=collection_strategy_profile,
    )
    summary["cloud_api_report_grade_validation_plan_hash"] = report_grade_validation_plan[
        "validation_plan_sha256"
    ]
    summary["cloud_api_report_grade_ready_slot_count"] = report_grade_validation_plan["ready_slot_count"]
    summary["cloud_api_report_grade_blocking_slot_count"] = report_grade_validation_plan["blocking_slot_count"]
    payload = {
        "command": "cloud-collect",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "manifest_path": str(manifest_path.resolve()),
        "manifest_sha256": compute_sha256(manifest_path),
        "output_dir": str(output_dir.resolve()),
        "responses_dir": str(responses_dir.resolve()),
        "summary": summary,
        "credential_handling": credential_handling,
        "cloud_api_provider_scope_profile": provider_scope_profile,
        "requests": collected,
        "skipped": skipped,
        "commercial_grade_ready": False,
        "commercial_gap_ids": ["#40"],
        "cloud_api_validation_matrix": cloud_api_validation_matrix(summary, credential_handling),
        "cloud_api_report_grade_assessment": api_report_grade,
        "cloud_api_collection_strategy_profile": collection_strategy_profile,
        "cloud_api_acquisition_manifest": acquisition_manifest,
        "cloud_api_report_grade_validation_plan": report_grade_validation_plan,
        "commercial_uplift_evidence": cloud_api_commercial_uplift_evidence(
            manifest_path=manifest_path,
            output_dir=output_dir,
            summary=summary,
            credential_handling=credential_handling,
            requests=collected,
            provider_scope_profile=provider_scope_profile,
            report_grade=api_report_grade,
            report_grade_validation_plan=report_grade_validation_plan,
        ),
        "functional_priority_profile": cloud_api_acquisition_functional_profile(
            manifest_path=manifest_path,
            output_dir=output_dir,
            summary=summary,
            credential_handling=credential_handling,
            requests=collected,
            provider_scope_profile=provider_scope_profile,
            report_grade_validation_plan=report_grade_validation_plan,
        ),
        "cloud_api_native_capabilities": dict(CLOUD_API_NATIVE_CAPABILITIES),
        "core_accuracy_gates": cloud_api_core_accuracy_gates(
            manifest_path=manifest_path,
            output_dir=output_dir,
            summary=summary,
            credential_handling=credential_handling,
            requests=collected,
            report_grade_validation_plan=report_grade_validation_plan,
        ),
        "forensic_review": cloud_api_forensic_review(
            gap_id="#40",
            artifact_goal="Cloud API acquisition manifest, bounded collection, response hashing, and import workflow",
            primary_evidence=[
                f"request_count={summary['request_count']}",
                f"collected_count={summary['collected_count']}",
                f"dry_run={summary['dry_run']}",
                f"responses_dir={responses_dir.resolve()}",
            ],
            report_grade_assessment=api_report_grade,
            blockers=CLOUD_API_REPORT_GRADE_BLOCKERS,
            caveats=[
                "Provider-specific OAuth/device-flow, scope discovery, pagination, and legal hold workflows remain validation-gated.",
                "Validate collected JSON against provider-native export views before report conclusions.",
            ],
        ),
        "cloud_api_analyst_review_profile": cloud_api_analyst_review_profile(
            manifest_path=manifest_path,
            output_dir=output_dir,
            responses_dir=responses_dir,
            summary=summary,
            credential_handling=credential_handling,
            requests=collected,
            provider_scope_profile=provider_scope_profile,
            acquisition_manifest=acquisition_manifest,
            report_grade=api_report_grade,
        ),
        "import_guidance": "Run `rapidtriage artifacts OUTPUT_DIR/responses --kind cloud-export` to normalize supported JSON responses.",
    }
    output_path = output_dir / (
        "rapidtriage-cloud-collect.dry-run.json" if dry_run else "rapidtriage-cloud-collect.json"
    )
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", errors="backslashreplace")
    payload["output"] = str(output_path.resolve())
    return payload
