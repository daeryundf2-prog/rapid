"""Accuracy gates and trusted diffs of cloud API and credential rows."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..audit import compute_sha256
from ..forensic_accuracy import build_accuracy_gate
from .constants import (
    CLOUD_API_NATIVE_CAPABILITIES,
    CLOUD_API_TRUSTED_DIFF_BLOCKER,
    CLOUD_API_TRUSTED_DIFF_TOOLS,
    CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER,
    CLOUD_CREDENTIAL_TRUSTED_TOOLS,
)
from .values import text_value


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
        response_manifest = (
            request.get("cloud_api_response_parser_manifest")
            if isinstance(request.get("cloud_api_response_parser_manifest"), Mapping)
            else {}
        )
        if response_manifest.get("manifest_sha256"):
            evidence_refs.append(f"response_parser_manifest_sha256:{response_manifest['manifest_sha256']}")
        pagination_profile = (
            request.get("pagination_execution_profile")
            if isinstance(request.get("pagination_execution_profile"), Mapping)
            else {}
        )
        if pagination_profile.get("profile_sha256"):
            evidence_refs.append(f"pagination_profile_sha256:{pagination_profile['profile_sha256']}")
    trusted_diff = summary.get("cloud_api_trusted_diff") if isinstance(summary.get("cloud_api_trusted_diff"), Mapping) else {}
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


def build_cloud_api_trusted_diff(
    rapid_requests: Iterable[Mapping[str, object]],
    trusted_rows: Iterable[Mapping[str, object]],
    *,
    trusted_tool: str,
    comparison_id: str = "cloud-api-provider-response-diff",
) -> dict[str, object]:
    rapid_index = {_cloud_api_diff_key(row): _cloud_api_diff_values(row) for row in rapid_requests}
    trusted_index = {_cloud_api_diff_key(row): _cloud_api_diff_values(row) for row in trusted_rows}
    rapid_index.pop("", None)
    trusted_index.pop("", None)
    missing_in_trusted = sorted(key for key in rapid_index if key not in trusted_index)
    unexpected_in_trusted = sorted(key for key in trusted_index if key not in rapid_index)
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index).intersection(trusted_index)):
        rapid = rapid_index[key]
        trusted = trusted_index[key]
        for field in ("service", "method", "url_sha256", "status", "response_sha256", "response_size"):
            left = rapid.get(field)
            right = trusted.get(field)
            if left not in (None, "") and right not in (None, "") and str(left) != str(right):
                mismatches.append({"row_key": key, "field": field, "rapid": str(left), "trusted": str(right)})
    tool_key = trusted_tool.strip().lower()
    tool_accepted = tool_key in CLOUD_API_TRUSTED_DIFF_TOOLS
    status = (
        "pass"
        if tool_accepted
        and rapid_index
        and trusted_index
        and not missing_in_trusted
        and not unexpected_in_trusted
        and not mismatches
        else "fail"
    )
    return {
        "profile_version": "cloud-api-trusted-diff-v1",
        "comparison_id": comparison_id,
        "status": status,
        "blocker_id": "" if status == "pass" else CLOUD_API_TRUSTED_DIFF_BLOCKER,
        "trusted_tool": trusted_tool,
        "trusted_tool_accepted": tool_accepted,
        "accepted_trusted_tools": sorted(CLOUD_API_TRUSTED_DIFF_TOOLS),
        "rapid_row_count": len(rapid_index),
        "trusted_row_count": len(trusted_index),
        "matched_row_count": len(set(rapid_index).intersection(trusted_index)),
        "missing_in_trusted": missing_in_trusted[:200],
        "unexpected_in_trusted": unexpected_in_trusted[:200],
        "mismatched_fields": mismatches[:200],
        "evidence_summary": "Rapid API response rows match trusted provider rows" if status == "pass" else "Trusted provider response diff is missing or mismatched",
    }


def _cloud_api_diff_key(row: Mapping[str, object]) -> str:
    values = _cloud_api_diff_values(row)
    if values.get("name"):
        return f"name:{values['name']}"
    if values.get("url_sha256"):
        return f"url:{values['url_sha256']}"
    parts = [
        str(values.get("service") or ""),
        str(values.get("method") or ""),
        str(values.get("status") or ""),
        str(values.get("response_sha256") or ""),
    ]
    return "cloud-api-fingerprint:" + hashlib.sha256("|".join(parts).encode("utf-8", errors="replace")).hexdigest()


def _cloud_api_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    return {
        "name": row.get("name"),
        "service": row.get("service"),
        "method": row.get("method"),
        "url_sha256": row.get("url_sha256"),
        "status": row.get("status"),
        "response_sha256": row.get("response_sha256"),
        "response_size": row.get("response_size"),
    }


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
        handling = request.get("credential_handling") if isinstance(request.get("credential_handling"), Mapping) else {}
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
    authority_profile = (
        credential_handling.get("credential_authority_profile")
        if isinstance(credential_handling.get("credential_authority_profile"), Mapping)
        else {}
    )
    if authority_profile:
        satisfied.append("credential authority profile")
        evidence_refs.append(f"authority_profile_version:{authority_profile.get('profile_version', '')}")
    authority_manifest = (
        credential_handling.get("credential_authority_manifest")
        if isinstance(credential_handling.get("credential_authority_manifest"), Mapping)
        else {}
    )
    if authority_manifest:
        satisfied.append("credential authority manifest")
        evidence_refs.append(
            f"credential_authority_manifest_sha256:{authority_manifest.get('authority_manifest_sha256', '')}"
        )
        if authority_manifest.get("raw_secret_values_stored") is False:
            satisfied.append("authority manifest stores no raw secrets")
    report_grade_validation_plan = (
        credential_handling.get("credential_report_grade_validation_plan")
        if isinstance(credential_handling.get("credential_report_grade_validation_plan"), Mapping)
        else {}
    )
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
    trusted_diff = (
        credential_handling.get("credential_trusted_diff")
        if isinstance(credential_handling.get("credential_trusted_diff"), Mapping)
        else {}
    )
    if trusted_diff:
        evidence_refs.append(f"trusted_diff_status:{trusted_diff.get('status', '')}")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted credential authority/audit diff pass")
    return [build_accuracy_gate(41, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def build_cloud_credential_trusted_diff(
    rapid_rows: Iterable[Mapping[str, object]],
    trusted_rows: Iterable[Mapping[str, object]],
    *,
    trusted_tool: str,
    comparison_id: str = "cloud-credential-authority-diff",
) -> dict[str, object]:
    rapid_index = {_credential_diff_key(row): _credential_diff_values(row) for row in rapid_rows}
    trusted_index = {_credential_diff_key(row): _credential_diff_values(row) for row in trusted_rows}
    rapid_index.pop("", None)
    trusted_index.pop("", None)
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index).intersection(trusted_index)):
        for field in ("credential_storage", "scope_hash", "consent_record_id", "vault_record_id", "legal_authority_id"):
            left = rapid_index[key].get(field)
            right = trusted_index[key].get(field)
            if left and right and left != right:
                mismatches.append({"row_key": key, "field": field, "rapid": left, "trusted": right})
    tool_key = trusted_tool.strip().lower()
    accepted = tool_key in CLOUD_CREDENTIAL_TRUSTED_TOOLS
    status = "pass" if accepted and rapid_index and trusted_index and not missing and not extra and not mismatches else "fail"
    return {
        "profile_version": "cloud-credential-trusted-diff-v1",
        "comparison_id": comparison_id,
        "status": status,
        "blocker_id": "" if status == "pass" else CLOUD_CREDENTIAL_TRUSTED_DIFF_BLOCKER,
        "trusted_tool": trusted_tool,
        "trusted_tool_accepted": accepted,
        "accepted_trusted_tools": sorted(CLOUD_CREDENTIAL_TRUSTED_TOOLS),
        "rapid_row_count": len(rapid_index),
        "trusted_row_count": len(trusted_index),
        "matched_row_count": len(set(rapid_index).intersection(trusted_index)),
        "missing_in_trusted": missing[:100],
        "unexpected_in_trusted": extra[:100],
        "mismatched_fields": mismatches[:100],
    }


def _credential_diff_key(row: Mapping[str, object]) -> str:
    values = _credential_diff_values(row)
    parts = [
        values.get("bearer_token_env", ""),
        values.get("credential_storage", ""),
        values.get("scope_hash", ""),
        values.get("consent_record_id", ""),
        values.get("legal_authority_id", ""),
    ]
    return "credential:" + hashlib.sha256("|".join(parts).encode("utf-8", errors="replace")).hexdigest()


def _credential_diff_values(row: Mapping[str, object]) -> dict[str, str]:
    scope = text_value(row.get("scope") or row.get("scope_inventory") or row.get("provider_scope_inventory"))
    return {
        "bearer_token_env": text_value(row.get("bearer_token_env") or row.get("token_env")),
        "credential_storage": text_value(row.get("credential_storage")),
        "scope_hash": text_value(row.get("scope_hash") or (hashlib.sha256(scope.encode("utf-8")).hexdigest() if scope else "")),
        "consent_record_id": text_value(row.get("consent_record_id") or row.get("provider_oauth_consent_record")),
        "vault_record_id": text_value(row.get("vault_record_id") or row.get("secure_token_vault")),
        "legal_authority_id": text_value(row.get("legal_authority_id") or row.get("authority_record_id")),
    }
