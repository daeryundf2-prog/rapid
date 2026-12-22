"""Validation matrices, reportability decision and analyst review of cloud rows."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from ..review import build_forensic_review
from .constants import (
    CLOUD_QC_PREP_CONTRACTS,
    CLOUD_QC_PREP_ITEMS,
    CLOUD_REPORT_GRADE_BLOCKERS,
    CLOUD_TRUSTED_DIFF_BLOCKERS,
    CloudGap,
)
from .values import optional_text


def cloud_gap_ids(service: str, artifact_type: str) -> CloudGap:
    lowered = f"{service} {artifact_type}".lower()
    if any(token in lowered for token in ("iaas", "cloudtrail", "aws", "azure", "entra", "gcp-audit", "google cloud")):
        return ["#40"], "iaas-cloud"
    if any(token in lowered for token in ("slack", "discord", "dropbox", "box", "zoom", "notion", "atlassian", "github")):
        return ["#37", "#38", "#39"], "collaboration-saas"
    if any(token in lowered for token in ("microsoft", "m365", "office", "onedrive", "teams")):
        return ["#39"], "microsoft-365"
    if any(token in lowered for token in ("icloud", "apple")):
        return ["#38"], "apple-icloud"
    if any(token in lowered for token in ("gmail", "google", "takeout", "google-drive")):
        return ["#37"], "google"
    return ["#37", "#38", "#39"], "cloud-export"


def _gap_numbers(gap_ids: Iterable[str]) -> list[int]:
    numbers: list[int] = []
    for gap_id in gap_ids:
        text = str(gap_id).lstrip("#")
        if text.isdigit():
            numbers.append(int(text))
    return numbers


def cloud_validation_matrix(checks: Mapping[str, object]) -> list[dict[str, object]]:
    return [
        {
            "id": "source-hash-present",
            "label": "Cloud export source is hashed",
            "passed": True,
            "severity": "critical",
        },
        {
            "id": "core-fields-normalized",
            "label": "Core timestamp/account/content fields are normalized",
            "passed": bool(checks.get("has_required_field_candidate", True)),
            "severity": "high",
        },
        {
            "id": "provider-scope-verified",
            "label": "Provider export scope, API scope, and tenant/account ownership are verified",
            "passed": bool(checks.get("provider_scope_verified")),
            "severity": "critical",
        },
        {
            "id": "deleted-and-sharing-state",
            "label": "Deleted object state, sharing/permission graph, and retention semantics are validated",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "known-answer-cloud-validation",
            "label": "Parser behavior is validated against provider known-answer exports",
            "passed": False,
            "severity": "critical",
        },
    ]


def cloud_report_grade_assessment(gap_ids: list[str], family: str, service: str) -> dict[str, object]:
    trusted_diff_blockers = [
        CLOUD_TRUSTED_DIFF_BLOCKERS[number]
        for number in _gap_numbers(gap_ids)
        if number in CLOUD_TRUSTED_DIFF_BLOCKERS
    ]
    return {
        "status": "validation-required",
        "commercial_gap_ids": list(gap_ids),
        "cloud_family": family,
        "service": service,
        "blockers": [*CLOUD_REPORT_GRADE_BLOCKERS, *trusted_diff_blockers],
        "ready_for_court_report": False,
        "recommended_validation": [
            "Preserve provider export/API scope, account ownership proof, timestamps/timezone notes, and original export hashes.",
            "Validate key mail/file/message/audit rows against provider-native views or known-answer exports before testimony.",
        ],
    }


def cloud_reportability_decision(
    *,
    item_numbers: list[int],
    family: str,
    service: str,
    validation_checks: Mapping[str, object],
    failed_validation_matrix_ids: list[str],
    failed_issue_matrix_ids: list[str],
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = {str(item) for item in report_grade.get("blockers") or CLOUD_REPORT_GRADE_BLOCKERS if str(item)}
    blockers.update(f"matrix:{item}" for item in failed_validation_matrix_ids)
    blockers.update(f"issue:{item}" for item in failed_issue_matrix_ids)
    if not validation_checks.get("provider_scope_verified"):
        blockers.add("provider-export-scope-not-verified")
    if not validation_checks.get("original_export_hash_verified"):
        blockers.add("original-cloud-export-hash-not-verified")
    if not validation_checks.get("provider_known_answer_validated"):
        blockers.add("provider-known-answer-corpus-not-attached")
    trusted_diff = trusted_diff or {}
    if trusted_diff.get("status") != "pass":
        for number in item_numbers:
            blocker = CLOUD_TRUSTED_DIFF_BLOCKERS.get(number)
            if blocker:
                blockers.add(blocker)
    primary = item_numbers[0] if item_numbers else 37
    decisions = {
        37: ("do-not-report-google-takeout-as-product-matrix-complete", "google-export-triage-pivot"),
        38: ("do-not-report-icloud-export-as-account-or-photo-complete", "icloud-export-triage-pivot"),
        39: ("do-not-report-m365-export-as-tenant-or-permission-complete", "m365-export-triage-pivot"),
    }
    decision, allowed_use = decisions.get(primary, ("do-not-report-cloud-export-as-commercial-grade", "cloud-export-triage-pivot"))
    return {
        "profile_version": "cloud-export-reportability-decision-v1",
        "commercial_gap_ids": [f"#{number}" for number in item_numbers],
        "qc_prep_item_numbers": cloud_qc_prep_item_numbers(family),
        "qc_prep_contracts": cloud_qc_prep_contracts(family),
        "decision": decision,
        "allowed_use": allowed_use,
        "family": family,
        "service": service,
        "blockers": sorted(blockers),
        "failed_validation_matrix_ids": list(failed_validation_matrix_ids),
        "failed_issue_matrix_ids": list(failed_issue_matrix_ids),
        "source_subject_or_object": optional_text(
            details.get("subject") or details.get("file_name") or details.get("chat_id") or details.get("account_email")
        ),
        "ready_for_court_report": False,
        "required_before_report": [
            "attach provider export/API scope, account ownership proof, timestamps/timezone notes, and original export hashes",
            "validate rows against provider-native views or known-answer exports",
            "attach a passing trusted provider/export diff for every claimed Google, iCloud, or Microsoft row family",
            "document retention/deleted-state, sharing/permission, sidecar, and product-scope limitations",
        ],
    }


def cloud_qc_prep_item_numbers(family: str) -> list[int]:
    item_number = CLOUD_QC_PREP_ITEMS.get(family)
    return [item_number] if item_number else []


def cloud_qc_prep_contracts(family: str) -> list[dict[str, object]]:
    return [dict(CLOUD_QC_PREP_CONTRACTS[number]) for number in cloud_qc_prep_item_numbers(family)]


def cloud_issue_matrix(family: str, artifact_type: str) -> list[dict[str, object]]:
    is_microsoft = family == "microsoft-365"
    is_google = family == "google"
    is_apple = family == "apple-icloud"
    is_message = artifact_type in {"cloud-message", "cloud-mail"}
    is_file = artifact_type == "cloud-file"
    return [
        {
            "id": "export-scope-captured",
            "label": "Provider export/API scope, selected products, tenant/account owner, and request time are captured",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "retention-hold-and-deleted-state",
            "label": "Retention policy, hold state, deleted object state, and audit retention are validated",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "provider-storage-model",
            "label": "Provider-specific storage model is understood for this artifact type",
            "passed": False,
            "severity": "critical" if is_microsoft and is_message else "high",
        },
        {
            "id": "sidecar-and-metadata-merge",
            "label": "Sidecar JSON/CSV metadata is merged back to files/messages where needed",
            "passed": False,
            "severity": "high" if (is_google or is_file) else "medium",
        },
        {
            "id": "shared-item-permissions",
            "label": "Sharing, membership, permissions, reactions, edits, and comments are preserved",
            "passed": False,
            "severity": "high" if is_file or is_message else "medium",
        },
        {
            "id": "icloud-copy-limitations",
            "label": "iCloud copy/export limitations such as shared album fidelity and third-party containers are disclosed",
            "passed": not is_apple,
            "severity": "high" if is_apple else "low",
        },
        {
            "id": "known-answer-provider-corpus",
            "label": "Output is diffed against provider-native view and known-answer export corpus",
            "passed": False,
            "severity": "critical",
        },
    ]


def cloud_forensic_review(
    *,
    gap_ids: list[str],
    family: str,
    service: str,
    artifact_type: str,
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    primary = [
        f"artifact_type={artifact_type}",
        f"family={family}",
        f"service={service or optional_text(details.get('service'))}",
        f"event_type={optional_text(details.get('event_type'))}",
    ]
    for key in ("timestamp", "subject", "file_name", "chat_id", "operation", "account_email", "url"):
        value = optional_text(details.get(key))
        if value:
            primary.append(f"{key}={value}")
    return build_forensic_review(
        gap_id=gap_ids[0] if gap_ids else "#37",
        artifact_goal="Cloud provider export mail/file/message/audit/account normalization and validation",
        primary_evidence=primary,
        validation_required=True,
        report_grade_assessment=report_grade,
        blockers=CLOUD_REPORT_GRADE_BLOCKERS,
        caveats=[
            "Cloud export rows are provider-export scoped; preserve export/API scope, account ownership, and original hashes.",
            "Deleted state, retention/eDiscovery semantics, sharing graph, and provider-native completeness remain validation-gated.",
        ],
    )


def cloud_analyst_review_profile(
    *,
    gap_ids: list[str],
    family: str,
    service: str,
    artifact_type: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
) -> dict[str, object]:
    manifest = details.get("cloud_export_import_manifest") if isinstance(details.get("cloud_export_import_manifest"), Mapping) else {}
    viewer_locator = manifest.get("source_viewer_locator") if isinstance(manifest.get("source_viewer_locator"), Mapping) else {}
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    risk_flags = details.get("risk_flags") if isinstance(details.get("risk_flags"), list) else []
    row_pivots_value = manifest.get("row_pivots")
    if isinstance(row_pivots_value, Mapping):
        row_pivots = [f"{key}={value}" for key, value in row_pivots_value.items()]
    elif isinstance(row_pivots_value, list):
        row_pivots = [optional_text(value) for value in row_pivots_value if optional_text(value)]
    else:
        row_pivots = []
    profile_names = [
        key
        for key in (
            "google_takeout_review_profile",
            "icloud_export_review_profile",
            "m365_export_review_profile",
            "collaboration_message_review_profile",
        )
        if isinstance(details.get(key), Mapping)
    ]
    return {
        "profile_version": "cloud-analyst-review-profile-v1",
        "gap_ids": list(gap_ids),
        "artifact_type": artifact_type,
        "cloud_family": family,
        "service": service or optional_text(details.get("service")),
        "source_index": source_index,
        "severity": "high" if risk_flags else "medium",
        "summary": f"{artifact_type} / {family} / {service or optional_text(details.get('service')) or 'unknown-service'}",
        "evidence_interpretation": "Provider export/API row normalization and source-scoped cloud review pivot",
        "not_proof_of": [
            "complete provider account export",
            "deleted object recovery",
            "tenant-wide permission graph",
            "provider-native API equivalence",
            "retention/eDiscovery completeness",
        ],
        "analyst_questions": [
            "Does this row match the provider-native export or admin/eDiscovery view?",
            "Are export scope, account ownership, timezone, retention, and source hash preserved?",
            "Do attachments, shared permissions, reactions, or deleted/version history need a provider-specific diff?",
            "Should this row be correlated with email, browser, mobile, timeline, or entity views?",
        ],
        "primary_pivots": [
            value
            for value in (
                optional_text(details.get("message_id")),
                optional_text(details.get("thread_root_id")),
                optional_text(details.get("normalized_thread_subject")),
                optional_text(details.get("reply_to_message_id")),
                optional_text(details.get("file_id")),
                optional_text(details.get("file_name")),
                optional_text(details.get("version_id")),
                optional_text(details.get("chat_id")),
                optional_text(details.get("operation")),
                optional_text(details.get("account_email")),
                optional_text(details.get("url")),
            )
            if value
        ][:8],
        "source_field_values": {
            "source_path": source_path,
            "source_sha256": source_hashes.get("sha256", ""),
            "source_index": source_index,
            "event_type": optional_text(details.get("event_type")),
            "timestamp": optional_text(details.get("timestamp")),
            "subject": optional_text(details.get("subject")),
            "thread_root_id": optional_text(details.get("thread_root_id")),
            "normalized_thread_subject": optional_text(details.get("normalized_thread_subject")),
            "reply_to_message_id": optional_text(details.get("reply_to_message_id")),
            "attachment_count": optional_text(details.get("attachment_count")),
            "reaction_count": optional_text(details.get("reaction_count")),
            "file_name": optional_text(details.get("file_name")),
            "permission_count": optional_text(details.get("permission_count")),
            "sharing_link_count": optional_text(details.get("sharing_link_count")),
            "version_id": optional_text(details.get("version_id")),
            "deleted_status": optional_text(details.get("deleted_status")),
            "operation": optional_text(details.get("operation")),
            "manifest_sha256": optional_text(manifest.get("manifest_sha256")),
            "viewer": optional_text(viewer_locator.get("viewer")),
        },
        "provider_profiles_present": profile_names,
        "row_pivots": list(row_pivots),
        "correlation_targets": [
            "provider-native export/API diff",
            "account ownership and legal scope",
            "email/mobile/browser/timeline correlation",
            "sharing and permission review",
            "retention/deleted-state validation",
        ],
        "risk_tags": sorted(set(map(str, risk_flags)) | {"cloud-validation-required"}),
        "validation_required": True,
        "report_grade_ready": False,
        "validation_snapshot": dict(validation_checks),
        "commercial_blockers": list(report_grade.get("blockers", CLOUD_REPORT_GRADE_BLOCKERS)),
        "report_guidance": "Use as a provider-export review pivot until source scope, native provider diff, and known-answer corpus evidence are attached.",
    }
