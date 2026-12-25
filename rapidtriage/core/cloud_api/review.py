"""Validation matrix, uplift evidence and analyst review of a cloud API collection."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ..audit import compute_sha256
from .acquisition import cloud_api_collection_strategy_profile
from .constants import (
    CLOUD_API_NATIVE_CAPABILITIES,
    CLOUD_API_REPORT_GRADE_BLOCKERS,
    CLOUD_API_TRUSTED_DIFF_BLOCKER,
    CLOUD_API_TRUSTED_DIFF_TOOLS,
    DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
    DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
    FUNCTIONAL_EXPANSION_BATCH_ID,
)
from .pagination import pagination_execution_profiles
from .values import mapping_field


def cloud_api_analyst_review_profile(
    *,
    manifest_path: Path,
    output_dir: Path,
    responses_dir: Path,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    requests: list[Mapping[str, object]],
    provider_scope_profile: Mapping[str, object],
    acquisition_manifest: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    response_hashes = [str(row.get("response_sha256")) for row in requests if row.get("response_sha256")][:25]
    services = sorted({str(row.get("service") or "") for row in requests if row.get("service")})
    return {
        "profile_version": "cloud-api-analyst-review-profile-v1",
        "gap_ids": ["#40"],
        "artifact_type": "cloud-api-collection",
        "provider": str(provider_scope_profile.get("provider") or ""),
        "services": services,
        "severity": "high" if int(summary.get("error_count") or 0) else "medium",
        "summary": (
            f"cloud-api requests={summary.get('request_count', 0)} "
            f"collected={summary.get('collected_count', 0)} dry_run={summary.get('dry_run', False)}"
        ),
        "evidence_interpretation": "Manifest-driven cloud API collection with redacted credential handling and response hash provenance",
        "not_proof_of": [
            "complete provider account acquisition",
            "provider OAuth/device-flow correctness",
            "pagination/delta completeness",
            "deleted or retained object completeness",
            "legal hold/eDiscovery equivalence",
        ],
        "analyst_questions": [
            "Does the manifest scope match written legal authority and provider consent records?",
            "Do response hashes match provider-native export/API replay evidence?",
            "Were pagination, throttling, retry, and delta tokens fully exercised?",
            "Should collected JSON be normalized through cloud-export and correlated with email/mobile/browser timelines?",
        ],
        "primary_pivots": [
            value
            for value in (
                str(provider_scope_profile.get("provider") or ""),
                str(provider_scope_profile.get("account") or ""),
                str(summary.get("cloud_api_acquisition_manifest_hash") or ""),
                *response_hashes[:3],
            )
            if value
        ],
        "source_field_values": {
            "manifest_path": str(manifest_path.resolve()),
            "manifest_sha256": compute_sha256(manifest_path),
            "output_dir": str(output_dir.resolve()),
            "responses_dir": str(responses_dir.resolve()),
            "request_count": int(summary.get("request_count") or 0),
            "collected_count": int(summary.get("collected_count") or 0),
            "error_count": int(summary.get("error_count") or 0),
            "dry_run": bool(summary.get("dry_run")),
            "acquisition_manifest_sha256": str(acquisition_manifest.get("manifest_sha256") or ""),
            "response_sha256_samples": response_hashes,
            "credential_storage": str(credential_handling.get("credential_storage") or ""),
            "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
        },
        "correlation_targets": [
            "provider-native API/export diff",
            "legal authority and consent record",
            "credential authority/audit manifest",
            "cloud-export normalized rows",
            "email/mobile/browser/timeline correlation",
        ],
        "risk_tags": sorted(
            {
                "cloud-api-validation-required",
                *list(report_grade.get("failed_check_ids") or []),
                *([] if not credential_handling.get("tokens_written_to_output") else ["token-output-risk"]),
            }
        ),
        "validation_required": True,
        "report_grade_ready": False,
        "credential_boundary": {
            "headers_redacted": bool(credential_handling.get("headers_redacted")),
            "tokens_written_to_output": bool(credential_handling.get("tokens_written_to_output")),
            "secure_token_vault_integrated": bool(credential_handling.get("secure_token_vault_integrated")),
            "controlled_reveal_policy": str(credential_handling.get("controlled_reveal_policy") or ""),
        },
        "commercial_blockers": list(report_grade.get("blockers", CLOUD_API_REPORT_GRADE_BLOCKERS)),
        "report_guidance": "Use as a cloud acquisition review pivot until provider-native diff, pagination evidence, legal authority, and credential audit evidence are attached.",
    }


def cloud_api_validation_matrix(summary: Mapping[str, object], credential_handling: Mapping[str, object]) -> list[dict[str, object]]:
    return [
        {
            "id": "manifest-validated",
            "label": "Collection manifest has valid request definitions",
            "passed": int(summary.get("request_count") or 0) > 0,
            "severity": "critical",
        },
        {
            "id": "credentials-redacted",
            "label": "Credential values are redacted and not written to output",
            "passed": bool(credential_handling.get("headers_redacted"))
            and not bool(credential_handling.get("tokens_written_to_output")),
            "severity": "critical",
        },
        {
            "id": "response-hashes-or-dry-run",
            "label": "Collected responses are hashed, or dry-run validation was requested",
            # WHY: a count is never below 0, so ">= 0" passed a live collection whose every request failed; only a
            # successful row carries its response's SHA-256 digest (requests.py), so at least one must be collected.
            "passed": bool(summary.get("dry_run")) or int(summary.get("collected_count") or 0) > 0,
            "severity": "high",
        },
        {
            "id": "response-parser-manifest",
            "label": "Each collected or dry-run response row carries a source-viewer citation manifest",
            "passed": bool(summary.get("response_parser_manifest_count")),
            "severity": "high",
        },
        {
            "id": "pagination-execution-profile",
            "label": "Declared next-link pagination is executed with hashed page sidecars and token hashes",
            "passed": int(summary.get("pagination_executed_count") or 0) > 0,
            "severity": "high",
        },
        {
            "id": "provider-oauth-scope-capture",
            "label": "Provider-specific OAuth consent, scopes, and legal hold metadata are captured",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "incremental-known-answer-validation",
            "label": "Incremental collection and provider API behavior are known-answer validated",
            "passed": False,
            "severity": "critical",
        },
    ]


def cloud_api_report_grade_assessment() -> dict[str, object]:
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#40"],
        "blockers": [*CLOUD_API_REPORT_GRADE_BLOCKERS, CLOUD_API_TRUSTED_DIFF_BLOCKER],
        "ready_for_court_report": False,
        "recommended_validation": [
            "Capture account authorization, provider scopes, consent/legal-hold context, and API version metadata.",
            "Validate collected JSON against provider-native export views before report-grade use.",
        ],
    }


def cloud_api_commercial_uplift_evidence(
    *,
    manifest_path: Path,
    output_dir: Path,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    requests: list[dict[str, object]],
    provider_scope_profile: Mapping[str, object],
    report_grade: Mapping[str, object],
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    matrix = cloud_api_validation_matrix(summary, credential_handling)
    trusted_diff = mapping_field(summary, "cloud_api_trusted_diff")
    report_grade_validation_plan = report_grade_validation_plan or {}
    passed_validation_matrix_ids = [str(item.get("id")) for item in matrix if item.get("passed")]
    failed_validation_matrix_ids = [str(item.get("id")) for item in matrix if not item.get("passed")]
    return {
        "batch_id": "commercial-uplift-036-040",
        "item_numbers": [40],
        "implementation_track": "cloud-api-acquisition-workflow",
        "objective": "Expose cloud API collection manifest validation, credential redaction, response hash provenance, and provider OAuth/scope blockers.",
        "reportability_decision": cloud_api_reportability_decision(
            summary=summary,
            credential_handling=credential_handling,
            failed_validation_matrix_ids=failed_validation_matrix_ids,
            report_grade=report_grade,
            trusted_diff=trusted_diff,
        ),
        "source_refs": [
            f"manifest_path:{manifest_path.resolve()}",
            f"manifest_sha256:{compute_sha256(manifest_path)}",
            f"output_dir:{output_dir.resolve()}",
            f"cloud_api_acquisition_manifest_sha256:{summary.get('cloud_api_acquisition_manifest_hash', '')}",
            f"cloud_api_report_grade_validation_plan_sha256:{summary.get('cloud_api_report_grade_validation_plan_hash', '')}",
            *[f"response_sha256:{request.get('response_sha256')}" for request in requests[:5] if request.get("response_sha256")],
            *[
                f"pagination_profile_sha256:{request.get('pagination_execution_profile', {}).get('profile_sha256')}"
                for request in requests[:5]
                if isinstance(request.get("pagination_execution_profile"), Mapping)
                and request.get("pagination_execution_profile", {}).get("profile_sha256")
            ],
            *[
                f"response_parser_manifest_sha256:{request.get('cloud_api_response_parser_manifest', {}).get('manifest_sha256')}"
                for request in requests[:5]
                if isinstance(request.get("cloud_api_response_parser_manifest"), Mapping)
                and request.get("cloud_api_response_parser_manifest", {}).get("manifest_sha256")
            ],
        ],
        "cloud_api_collection_strategy_profile": cloud_api_collection_strategy_profile(
            manifest_path=manifest_path,
            summary=summary,
            credential_handling=credential_handling,
            requests=requests,
            provider_scope_profile=provider_scope_profile,
        ),
        "passed_validation_matrix_ids": passed_validation_matrix_ids,
        "failed_validation_matrix_ids": failed_validation_matrix_ids,
        "report_grade_status": str(report_grade.get("status") or ""),
        "trusted_diff": dict(trusted_diff) if trusted_diff else {
            "status": "missing",
            "blocker_id": CLOUD_API_TRUSTED_DIFF_BLOCKER,
            "required_tools": sorted(CLOUD_API_TRUSTED_DIFF_TOOLS),
        },
        "commercial_blockers": list(report_grade.get("blockers") or CLOUD_API_REPORT_GRADE_BLOCKERS),
        "large_data_controls": {
            "timeout_seconds": DEFAULT_CLOUD_API_TIMEOUT_SECONDS,
            "max_response_bytes": DEFAULT_CLOUD_API_MAX_RESPONSE_BYTES,
            "request_count": int(summary.get("request_count") or 0),
            "collected_count": int(summary.get("collected_count") or 0),
            "dry_run": bool(summary.get("dry_run")),
            "cloud_api_acquisition_manifest_hash": str(summary.get("cloud_api_acquisition_manifest_hash") or ""),
            "cloud_api_report_grade_validation_plan_hash": str(
                summary.get("cloud_api_report_grade_validation_plan_hash") or ""
            ),
            "cloud_api_report_grade_ready_slot_count": int(
                report_grade_validation_plan.get("ready_slot_count") or 0
            ),
            "cloud_api_report_grade_blocking_slot_count": int(
                report_grade_validation_plan.get("blocking_slot_count") or 0
            ),
            "response_parser_manifest_count": int(summary.get("response_parser_manifest_count") or 0),
            "pagination_profile_count": int(summary.get("pagination_profile_count") or 0),
            "pagination_executed_count": int(summary.get("pagination_executed_count") or 0),
            "cloud_api_pagination_page_count": int(summary.get("cloud_api_pagination_page_count") or 0),
            "cloud_api_pagination_delta_token_hash_count": int(
                summary.get("cloud_api_pagination_delta_token_hash_count") or 0
            ),
            "provider_scope_inventory_captured": bool(provider_scope_profile.get("scope_inventory_captured")),
            "provider_scope_profile_present": bool(provider_scope_profile),
            "provider_specific_oauth_flow": False,
            "bounded_pagination_execution": CLOUD_API_NATIVE_CAPABILITIES["bounded_pagination_execution"],
            "incremental_delta_collection": False,
            "known_answer_cloud_api_corpus_required": True,
        },
        "next_internal_step": "Add provider OAuth/device flow, scope capture, pagination/backoff manifests, delta collection, and provider API known-answer validation.",
        "external_evidence_required": True,
    }


def cloud_api_acquisition_functional_profile(
    *,
    manifest_path: Path,
    output_dir: Path,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    requests: Iterable[Mapping[str, object]],
    provider_scope_profile: Mapping[str, object],
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    request_rows = list(requests)
    report_grade_validation_plan = report_grade_validation_plan or {}
    response_hash_count = sum(1 for row in request_rows if row.get("response_sha256"))
    response_manifest_count = sum(
        1 for row in request_rows if isinstance(row.get("cloud_api_response_parser_manifest"), Mapping)
    )
    redacted_count = sum(
        1
        for row in request_rows
        if isinstance(row.get("credential_handling"), Mapping)
        and row.get("credential_handling", {}).get("sensitive_values_redacted")
    )
    pagination_profiles = pagination_execution_profiles(request_rows)
    pagination_executed_count = sum(1 for profile in pagination_profiles if profile.get("executed"))
    pagination_page_count = sum(int(profile.get("page_count") or 0) for profile in pagination_profiles)
    failed_checks = [
        check
        for check, failed in {
            "provider-oauth-device-flow-not-implemented": not CLOUD_API_NATIVE_CAPABILITIES[
                "provider_specific_oauth_flow"
            ],
            "provider-scope-discovery-not-implemented": not CLOUD_API_NATIVE_CAPABILITIES["provider_scope_discovery"],
            "incremental-pagination-delta-not-implemented": not CLOUD_API_NATIVE_CAPABILITIES[
                "incremental_delta_collection"
            ],
            "secure-token-vault-not-integrated": not credential_handling.get("secure_token_vault_integrated"),
            "trusted-provider-api-diff-required": True,
        }.items()
        if failed
    ]
    return {
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "item_number": 56,
        "implementation_track": "cloud-api-acquisition",
        "status": "usable-manifest-collector-not-provider-complete",
        "manifest_path": str(manifest_path.resolve()),
        "output_dir": str(output_dir.resolve()),
        "implemented_controls": {
            "manifest_driven_https_requests": CLOUD_API_NATIVE_CAPABILITIES["manifest_driven_https_requests"],
            "dry_run_validation": CLOUD_API_NATIVE_CAPABILITIES["dry_run_validation"],
            "credential_redaction": bool(credential_handling.get("headers_redacted")),
            "environment_token_boundary": credential_handling.get("credential_storage") == "environment-variable-only",
            "response_hashing": response_hash_count > 0 or bool(summary.get("dry_run")),
            "bounded_response_size": CLOUD_API_NATIVE_CAPABILITIES["bounded_response_size"],
            "provider_scope_manifest_profile": bool(provider_scope_profile),
            "provider_scope_inventory_captured": bool(provider_scope_profile.get("scope_inventory_captured")),
            "cloud_api_acquisition_manifest_emitted": bool(summary.get("cloud_api_acquisition_manifest_hash")),
            "cloud_api_acquisition_manifest_hash": str(summary.get("cloud_api_acquisition_manifest_hash") or ""),
            "cloud_api_report_grade_validation_plan_emitted": bool(
                summary.get("cloud_api_report_grade_validation_plan_hash")
            ),
            "cloud_api_report_grade_validation_plan_hash": str(
                summary.get("cloud_api_report_grade_validation_plan_hash") or ""
            ),
            "cloud_api_report_grade_ready_slot_count": int(
                report_grade_validation_plan.get("ready_slot_count") or 0
            ),
            "cloud_api_report_grade_blocking_slot_count": int(
                report_grade_validation_plan.get("blocking_slot_count") or 0
            ),
            "pagination_execution_profiles_emitted": bool(pagination_profiles),
            "pagination_executed_count": pagination_executed_count,
            "pagination_page_count": pagination_page_count,
            "response_parser_manifests_emitted": response_manifest_count == len(request_rows)
            if request_rows
            else False,
            "local_only_default": True,
        },
        "evidence_counts": {
            "request_count": int(summary.get("request_count") or 0),
            "collected_count": int(summary.get("collected_count") or 0),
            "validated_count": int(summary.get("validated_count") or 0),
            "response_hash_count": response_hash_count,
            "response_parser_manifest_count": response_manifest_count,
            "redacted_request_count": redacted_count,
            "pagination_execution_profile_count": len(pagination_profiles),
            "pagination_executed_count": pagination_executed_count,
            "pagination_page_count": pagination_page_count,
            "report_grade_ready_slot_count": int(report_grade_validation_plan.get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(report_grade_validation_plan.get("blocking_slot_count") or 0),
        },
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "cloud-api-acquisition-manifest-emitted": bool(summary.get("cloud_api_acquisition_manifest_hash")),
                "cloud-api-report-grade-validation-plan-emitted": bool(
                    summary.get("cloud_api_report_grade_validation_plan_hash")
                ),
                "cloud-api-response-parser-manifests-emitted": response_manifest_count == len(request_rows)
                if request_rows
                else False,
                "cloud-api-pagination-execution-profile-emitted": bool(pagination_profiles),
                "cloud-api-pagination-pages-hashed": pagination_executed_count > 0 and pagination_page_count > 0,
                "cloud-api-source-manifest-hashed": bool(compute_sha256(manifest_path)),
                "cloud-api-credential-redaction-enabled": bool(credential_handling.get("headers_redacted")),
                "cloud-api-local-output-boundary": True,
            }.items()
            if passed
        ],
        "failed_validation_check_ids": failed_checks,
        "ready_for_court_report": False,
        "next_internal_step": "Add provider-specific OAuth/device-flow capture, scope inventory, pagination/backoff policy, and provider known-answer response diffs.",
    }


def cloud_api_reportability_decision(
    *,
    summary: Mapping[str, object],
    credential_handling: Mapping[str, object],
    failed_validation_matrix_ids: list[str],
    report_grade: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = {str(item) for item in report_grade.get("blockers") or CLOUD_API_REPORT_GRADE_BLOCKERS if str(item)}
    blockers.update(f"matrix:{item}" for item in failed_validation_matrix_ids)
    if not credential_handling.get("provider_scope_inventory"):
        blockers.add("provider-scope-inventory-not-captured")
    if not credential_handling.get("provider_oauth_consent_record"):
        blockers.add("oauth-consent-record-not-captured")
    if not summary.get("provider_api_known_answer_validated"):
        blockers.add("provider-api-known-answer-corpus-not-attached")
    trusted_diff = trusted_diff or {}
    if trusted_diff.get("status") != "pass":
        blockers.add(CLOUD_API_TRUSTED_DIFF_BLOCKER)
    return {
        "profile_version": "cloud-api-reportability-decision-v1",
        "commercial_gap_ids": ["#40"],
        "decision": "do-not-report-cloud-api-collection-as-provider-complete",
        "allowed_use": "cloud-api-response-triage-pivot",
        "blockers": sorted(blockers),
        "failed_validation_matrix_ids": list(failed_validation_matrix_ids),
        "request_count": int(summary.get("request_count") or 0),
        "collected_count": int(summary.get("collected_count") or 0),
        "dry_run": bool(summary.get("dry_run")),
        "credentials_redacted": bool(credential_handling.get("headers_redacted")),
        "ready_for_court_report": False,
        "required_before_report": [
            "capture provider OAuth/device-flow consent, scopes, legal hold, and account ownership evidence",
            "validate API pagination, delta, retry/backoff, and response schemas against provider known-answer data",
            "compare collected JSON with provider-native export or admin/eDiscovery views before testimony",
            "attach a passing trusted provider response diff for sampled API responses",
        ],
    }


def cloud_api_forensic_review(
    *,
    gap_id: str,
    artifact_goal: str,
    primary_evidence: list[str],
    report_grade_assessment: Mapping[str, object],
    blockers: list[str],
    caveats: list[str],
) -> dict[str, object]:
    return {
        "gap_id": gap_id,
        "artifact_goal": artifact_goal,
        "review_status": "triage-review",
        "report_grade_ready": bool(report_grade_assessment.get("ready_for_court_report")),
        "validation_required": True,
        "primary_evidence": [item for item in primary_evidence if item],
        "blockers": sorted({str(item) for item in [*blockers, *report_grade_assessment.get("blockers", [])]}),
        "caveats": caveats,
    }
