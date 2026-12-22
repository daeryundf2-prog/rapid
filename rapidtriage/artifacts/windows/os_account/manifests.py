"""Hashed manifests that tie account rows and their security context to the source."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence

from .constants import (
    OS_ACCOUNT_DIFF_COMPARE_FIELDS,
    OS_ACCOUNT_DIFF_REQUIRED_FIELDS,
    PARSER_VERSION,
)
from .values import rid_decimal, stable_os_account_json_sha256


def sam_security_context_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    account: Mapping[str, object],
    security_context: Mapping[str, object],
    security_context_rows: Sequence[Mapping[str, object]],
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    row_hashes = [stable_os_account_json_sha256(dict(row)) for row in security_context_rows]
    context_counts = Counter(str(row.get("context_type") or "") for row in security_context_rows if row.get("context_type"))
    high_risk_privileges = sorted(
        {
            str(row.get("privilege") or "")
            for row in security_context_rows
            if "high-risk-privilege" in list(row.get("risk_flags") or [])
        }
    )
    manifest: dict[str, object] = {
        "manifest_version": "sam-security-context-manifest-v1",
        "parser_version": PARSER_VERSION,
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "format": "registry-export-or-sam-security-system-hints",
        },
        "account_identity": {
            "user_name": str(account.get("user_name") or ""),
            "rid": str(account.get("rid") or ""),
            "rid_decimal": rid_decimal(str(account.get("rid") or "")),
            "sid": str(account.get("sid") or ""),
            "profile_path": str(account.get("profile_path") or ""),
            "account_disabled_hint": bool(account.get("account_disabled_hint")),
            "admin_hint": bool(account.get("admin_hint")),
            "uac_flags": list(account.get("uac_flags") or []),
        },
        "context_summary": {
            "row_count": len(security_context_rows),
            "row_hashes": row_hashes,
            "row_hash_manifest_sha256": stable_os_account_json_sha256(row_hashes),
            "context_type_counts": dict(sorted(context_counts.items())),
            "privileged_group_count": int(security_context.get("privileged_group_count") or 0),
            "inherited_privilege_count": int(security_context.get("inherited_privilege_count") or 0),
            "service_account_match_count": int(security_context.get("service_account_match_count") or 0),
            "lsa_sensitive_location_count": int(security_context.get("lsa_sensitive_location_count") or 0),
            "high_risk_privileges": high_risk_privileges,
        },
        "citation_refs": [
            {
                "kind": "account-source",
                "ref_id": "account-source",
                "source_path": source_path,
                "source_sha256": source_hashes.get("sha256", ""),
                "source_viewer_locator": {
                    "viewer": "registry-or-os-account-source",
                    "user_name": str(account.get("user_name") or ""),
                    "rid": str(account.get("rid") or ""),
                },
            },
            {
                "kind": "normalized-security-context-rows",
                "ref_id": "normalized-security-context-rows",
                "row_count": len(security_context_rows),
                "row_hashes": row_hashes[:100],
                "source_viewer_locator": {
                    "viewer": "account-security-context",
                    "row_types": sorted(context_counts),
                },
            },
        ],
        "validation_summary": {
            "passed_check_ids": [
                key.replace("_", "-")
                for key, value in validation_checks.items()
                if bool(value) and not key.startswith("requires_")
            ],
            "required_validation_ids": [
                key.replace("_", "-")
                for key, value in validation_checks.items()
                if bool(value) and key.startswith("requires_")
            ],
            "report_grade_status": str(report_grade.get("status") or ""),
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or []),
        },
        "reportability": {
            "allowed_use": "account-security-triage-pivot",
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "secret_values_redacted": True,
            "blockers": list(report_grade.get("blockers") or []),
        },
        "large_data_controls": {
            "row_hashes_are_bounded": True,
            "secret_values_are_not_indexed": True,
            "safe_for_case_db_indexing": True,
        },
    }
    manifest["manifest_sha256"] = stable_os_account_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def sam_security_system_row_manifest(
    *,
    row_type: str,
    source_path: str,
    source_hashes: Mapping[str, str],
    identity: Mapping[str, object],
    evidence: Mapping[str, object],
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    """Build a stable row-level citation/diff package for #6 account evidence."""

    normalized_row_type = row_type.strip().lower() or "account"
    required_fields = OS_ACCOUNT_DIFF_REQUIRED_FIELDS.get(normalized_row_type, ("row_type",))
    normalized_identity = {
        key: value
        for key, value in sorted(identity.items())
        if value not in ("", None, [], {})
    }
    evidence_summary = {
        key: value
        for key, value in sorted(evidence.items())
        if value not in ("", None, [], {})
    }
    row_identity_hash = stable_os_account_json_sha256(
        {
            "row_type": normalized_row_type,
            "identity": normalized_identity,
            "evidence": evidence_summary,
        }
    )
    missing_identity_fields = [
        field
        for field in required_fields
        if field != "row_type" and not normalized_identity.get(field) and not evidence_summary.get(field)
    ]
    manifest: dict[str, object] = {
        "manifest_version": "sam-security-system-row-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_gap_id": "#6",
        "row_type": normalized_row_type,
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "target_hives": ["SAM", "SECURITY", "SYSTEM"],
        },
        "identity": normalized_identity,
        "evidence_summary": evidence_summary,
        "row_identity_hash": row_identity_hash,
        "trusted_diff_contract": {
            "compare_fields": list(OS_ACCOUNT_DIFF_COMPARE_FIELDS),
            "required_fields_for_row_type": list(required_fields),
            "missing_identity_fields": missing_identity_fields,
            "trusted_tools": ["RECmd", "Registry Explorer", "RegRipper", "Windows API", "SAM parser"],
        },
        "validation_summary": {
            "passed_check_ids": [
                key.replace("_", "-")
                for key, value in validation_checks.items()
                if bool(value) and not key.startswith("requires_")
            ],
            "required_validation_ids": [
                key.replace("_", "-")
                for key, value in validation_checks.items()
                if bool(value) and key.startswith("requires_")
            ],
            "report_grade_status": str(report_grade.get("status") or ""),
            "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        },
        "reportability": {
            "allowed_use": "sam-security-system-row-review-pivot",
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "secret_values_redacted": True,
            "blockers": list(report_grade.get("blockers") or []),
        },
        "large_data_controls": {
            "row_manifest_is_bounded": True,
            "secret_values_are_not_indexed": True,
            "safe_for_case_db_indexing": True,
        },
    }
    manifest["manifest_sha256"] = stable_os_account_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest
