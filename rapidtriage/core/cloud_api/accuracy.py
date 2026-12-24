"""Accuracy gates and trusted diffs of cloud API and credential rows."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ..audit import compute_sha256
from ..forensic_accuracy import build_accuracy_gate
from .constants import (
    CLOUD_API_NATIVE_CAPABILITIES,
)
from .values import mapping_field


def cloud_api_core_accuracy_gates(
    *,
    manifest_path: Path,
    output_dir: Path,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    requests: list[dict[str, object]],
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    report_grade_validation_plan = report_grade_validation_plan or {}
    evidence_refs = [
        f"manifest_path:{manifest_path.resolve()}",
        f"manifest_sha256:{compute_sha256(manifest_path)}",
        f"output_dir:{output_dir.resolve()}",
    ]
    if summary.get("cloud_api_acquisition_manifest_hash"):
        evidence_refs.append(f"cloud_api_acquisition_manifest_sha256:{summary['cloud_api_acquisition_manifest_hash']}")
    if summary.get("cloud_api_report_grade_validation_plan_hash"):
        evidence_refs.append(
            f"cloud_api_report_grade_validation_plan_sha256:{summary['cloud_api_report_grade_validation_plan_hash']}"
        )
    for request in requests[:5]:
        if request.get("response_sha256"):
            evidence_refs.append(f"response_sha256:{request['response_sha256']}")
        if request.get("response_path"):
            evidence_refs.append(f"response_path:{request['response_path']}")
        response_manifest = mapping_field(request, "cloud_api_response_parser_manifest")
        if response_manifest.get("manifest_sha256"):
            evidence_refs.append(f"response_parser_manifest_sha256:{response_manifest['manifest_sha256']}")
        pagination_profile = mapping_field(request, "pagination_execution_profile")
        if pagination_profile.get("profile_sha256"):
            evidence_refs.append(f"pagination_profile_sha256:{pagination_profile['profile_sha256']}")
    trusted_diff = mapping_field(summary, "cloud_api_trusted_diff")
    if trusted_diff:
        evidence_refs.append(f"trusted_diff_status:{trusted_diff.get('status', '')}")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    satisfied: list[str] = []
    if int(summary.get("request_count") or 0) > 0:
        satisfied.append("manifest request validation")
    if bool(credential_handling.get("headers_redacted")) and not bool(credential_handling.get("tokens_written_to_output")):
        satisfied.append("credential redaction")
    if credential_handling.get("credential_strategy_profile"):
        satisfied.append("credential strategy profile")
    if summary.get("provider_scope_profile_present") or any(
        isinstance(request.get("request_acquisition_profile"), Mapping) for request in requests
    ):
        satisfied.append("request acquisition profile")
    if bool(summary.get("dry_run")) or any(request.get("response_sha256") for request in requests):
        satisfied.append("response hash/provenance")
    if summary.get("cloud_api_acquisition_manifest_hash"):
        satisfied.append("cloud API acquisition manifest")
    if summary.get("cloud_api_report_grade_validation_plan_hash"):
        satisfied.append("cloud API report-grade validation plan")
    if int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("cloud API report-grade ready slots")
    if summary.get("response_parser_manifest_count") or any(
        isinstance(request.get("cloud_api_response_parser_manifest"), Mapping) for request in requests
    ):
        satisfied.append("response parser/source viewer manifest")
    if int(summary.get("pagination_executed_count") or 0) > 0 or any(
        isinstance(request.get("pagination_execution_profile"), Mapping)
        and request.get("pagination_execution_profile", {}).get("executed")
        for request in requests
    ):
        satisfied.append("bounded pagination execution profile")
    if not CLOUD_API_NATIVE_CAPABILITIES["incremental_delta_collection"]:
        satisfied.append("pagination/backoff limitation warning")
    if credential_handling.get("legal_warning") and not CLOUD_API_NATIVE_CAPABILITIES["provider_specific_oauth_flow"]:
        satisfied.append("provider OAuth/scope/legal warning")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted cloud API/provider response diff pass")
    return [build_accuracy_gate(40, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def cloud_credential_core_accuracy_gates(
    *,
    manifest_path: Path,
    credential_handling: Mapping[str, object],
    requests: list[dict[str, object]],
) -> list[dict[str, object]]:
    evidence_refs = [
        f"manifest_path:{manifest_path.resolve()}",
        f"manifest_sha256:{compute_sha256(manifest_path)}",
        f"credential_storage:{credential_handling.get('credential_storage', '')}",
        f"bearer_token_env:{credential_handling.get('bearer_token_env', '')}",
    ]
    for request in requests[:5]:
        handling = mapping_field(request, "credential_handling")
        if handling.get("sensitive_header_names"):
            evidence_refs.append(f"sensitive_headers:{','.join(str(item) for item in handling['sensitive_header_names'])}")

    satisfied: list[str] = []
    if bool(credential_handling.get("headers_redacted")) and not bool(credential_handling.get("tokens_written_to_output")):
        satisfied.append("token value redaction")
    if credential_handling.get("credential_storage") in {"environment-variable-only", "vault"}:
        satisfied.append("environment or vault storage boundary")
    if credential_handling.get("scope_capture_status") == "not-captured" or credential_handling.get("legal_warning"):
        satisfied.append("scope and consent capture warning")
    if not bool(credential_handling.get("token_rotation_audit_present")):
        satisfied.append("rotation and revocation audit warning")
    if credential_handling.get("legal_warning") or credential_handling.get("audit_required"):
        satisfied.append("legal authority warning")
    if credential_handling.get("credential_strategy_profile"):
        satisfied.append("credential strategy profile")
    authority_profile = mapping_field(credential_handling, "credential_authority_profile")
    if authority_profile:
        satisfied.append("credential authority profile")
        evidence_refs.append(f"authority_profile_version:{authority_profile.get('profile_version', '')}")
    authority_manifest = mapping_field(credential_handling, "credential_authority_manifest")
    if authority_manifest:
        satisfied.append("credential authority manifest")
        evidence_refs.append(
            f"credential_authority_manifest_sha256:{authority_manifest.get('authority_manifest_sha256', '')}"
        )
        if authority_manifest.get("raw_secret_values_stored") is False:
            satisfied.append("authority manifest stores no raw secrets")
    report_grade_validation_plan = mapping_field(credential_handling, "credential_report_grade_validation_plan")
    if report_grade_validation_plan:
        satisfied.append("credential report-grade validation plan")
        evidence_refs.append(
            f"credential_report_grade_validation_plan_sha256:{report_grade_validation_plan.get('validation_plan_sha256', '')}"
        )
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 8:
            satisfied.append("credential report-grade ready slots")
    if credential_handling.get("controlled_reveal_policy") == "disabled-by-default" and not bool(
        credential_handling.get("raw_secret_reveal_allowed")
    ):
        satisfied.append("controlled reveal disabled by default")
    trusted_diff = mapping_field(credential_handling, "credential_trusted_diff")
    if trusted_diff:
        evidence_refs.append(f"trusted_diff_status:{trusted_diff.get('status', '')}")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted credential authority/audit diff pass")
    return [build_accuracy_gate(41, satisfied_checks=satisfied, evidence_refs=evidence_refs)]
