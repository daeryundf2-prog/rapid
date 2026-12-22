"""Browser secret store authority, validation plan and uplift evidence."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from .constants import (
    BROWSER_SECRET_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
    BROWSER_SECRET_TRUSTED_TOOLS,
    MAX_BROWSER_INVENTORY_FILES,
    MAX_BROWSER_INVENTORY_SAMPLE_FILES,
    QC_PREP_BROWSER_SECRET_CONTRACT,
    QC_PREP_BROWSER_SECRET_GOAL,
    QC_PREP_BROWSER_SECRET_ITEM,
)
from .values import count_field, mapping_field, stable_browser_sha256


def browser_secret_evidence(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
) -> dict[str, dict[str, object] | str]:
    """The secret-store checks, authority documents and assessment, keyed as the inventory row stores them."""
    checks = browser_secret_handling_validation_checks(sum(1 for row in storage_inventory if row.get("sensitive")))
    authority_profile = browser_secret_authority_profile(
        browser=browser,
        profile=profile,
        storage_inventory=storage_inventory,
        checks=checks,
    )
    authority_manifest = browser_secret_authority_manifest(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        checks=checks,
    )
    validation_plan = browser_secret_report_grade_validation_plan(
        browser=browser,
        profile=profile,
        user=user,
        profile_dir=profile_dir,
        storage_inventory=storage_inventory,
        checks=checks,
        authority_profile=authority_profile,
        authority_manifest=authority_manifest,
    )
    return {
        "secret_handling_validation_checks": checks,
        "browser_secret_authority_profile": authority_profile,
        "browser_secret_authority_manifest": authority_manifest,
        "browser_secret_report_grade_validation_plan": validation_plan,
        "browser_secret_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "browser_secret_handling_assessment": browser_secret_handling_assessment(checks),
    }


def browser_secret_handling_validation_checks(sensitive_count: int) -> dict[str, object]:
    return {
        "raw_secret_values_extracted": False,
        "cookie_values_decrypted": False,
        "password_values_decrypted": False,
        "session_tokens_extracted": False,
        "strict_legal_warning_present": True,
        "scope_review_required": sensitive_count > 0,
        "inventory_only_mode": True,
    }


def browser_secret_authority_profile(
    *,
    browser: str,
    profile: str,
    storage_inventory: Sequence[Mapping[str, object]],
    checks: Mapping[str, object],
) -> dict[str, object]:
    sensitive_rows = [row for row in storage_inventory if row.get("sensitive")]
    sensitive_type_counts = count_field(sensitive_rows, "storage_type")
    return {
        "profile_version": "browser-secret-authority-v1",
        "qc_prep_item_number": QC_PREP_BROWSER_SECRET_ITEM,
        "qc_prep_item_goal": QC_PREP_BROWSER_SECRET_GOAL,
        "qc_prep_contract": dict(QC_PREP_BROWSER_SECRET_CONTRACT),
        "selected_track": "inventory-only-controlled-reveal-required",
        "browser": browser,
        "profile": profile,
        "sensitive_inventory_count": len(sensitive_rows),
        "sensitive_storage_type_counts": sensitive_type_counts,
        "sensitive_storage_names": sorted(str(row.get("storage_name") or "") for row in sensitive_rows if row.get("storage_name"))[:50],
        "cookie_store_present": any(str(row.get("storage_type") or "") == "cookie" for row in sensitive_rows),
        "credential_store_present": any(str(row.get("storage_type") or "") == "credential" for row in sensitive_rows),
        "session_store_present": any(str(row.get("storage_type") or "") == "session" for row in sensitive_rows),
        "controlled_reveal_policy": "disabled-by-default",
        "raw_secret_reveal_allowed": False,
        "raw_secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
        "secret_values_redacted_by_default": not bool(checks.get("raw_secret_values_extracted")),
        "dpapi_keychain_integration": False,
        "browser_version_known_answer_validated": False,
        "legal_authority_record_required": bool(sensitive_rows),
        "reveal_audit_log_required": bool(sensitive_rows),
        "trusted_secret_authority_diff_required": True,
        "ready_for_court_report": False,
        "blockers": [
            "lawful-secret-reveal-authority-not-attached",
            "dpapi-keychain-known-answer-validation-required",
            "browser-version-secret-store-validation-required",
            "controlled-reveal-audit-log-required",
            BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        ],
        "required_before_report": [
            "document lawful authority and case scope before any external secret review",
            "validate browser-version and OS DPAPI/keychain behavior with known-answer fixtures",
            "record a per-store controlled reveal audit event before exposing any secret value",
            "attach a passing trusted browser secret authority diff before reporting decrypted or revealed secrets",
        ],
    }


def browser_secret_authority_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
    checks: Mapping[str, object],
) -> dict[str, object]:
    sensitive_rows = [row for row in storage_inventory if row.get("sensitive")]
    entries: list[dict[str, object]] = []
    for index, row in enumerate(sensitive_rows[:MAX_BROWSER_INVENTORY_FILES], start=1):
        source_path = str(row.get("source_path") or "")
        source_path_hash = hashlib.sha256(source_path.encode("utf-8", errors="ignore")).hexdigest() if source_path else ""
        entries.append(
            {
                "entry_index": index,
                "storage_type": str(row.get("storage_type") or ""),
                "storage_name": str(row.get("storage_name") or ""),
                "artifact_hint": str(row.get("artifact_hint") or ""),
                "relative_path": str(row.get("relative_path") or ""),
                "source_path_sha256": source_path_hash,
                "file_count": int(row.get("file_count") or 0),
                "total_bytes": int(row.get("total_bytes") or 0),
                "sample_file_count": len(row.get("sample_files") or [])
                if isinstance(row.get("sample_files"), list)
                else 0,
                "source_viewer_locator": {
                    "viewer": "browser-secret-inventory",
                    "profile_dir": str(profile_dir.resolve()),
                    "relative_path": str(row.get("relative_path") or ""),
                    "open_requires_authority": True,
                    "raw_secret_values_extracted": False,
                },
                "controlled_reveal_status": "blocked-by-default",
                "legal_authority_record_present": False,
                "reveal_audit_event_present": False,
                "trusted_authority_diff_present": False,
                "raw_secret_values_extracted": False,
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "browser-secret-authority-manifest-v1",
        "item_number": 42,
        "batch_id": "commercial-uplift-041-045",
        "qc_prep_item_number": QC_PREP_BROWSER_SECRET_ITEM,
        "qc_prep_item_goal": QC_PREP_BROWSER_SECRET_GOAL,
        "qc_prep_contract": dict(QC_PREP_BROWSER_SECRET_CONTRACT),
        "selected_track": "per-store-controlled-reveal-inventory",
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "sensitive_store_count": len(sensitive_rows),
        "entry_count": len(entries),
        "entry_cap": MAX_BROWSER_INVENTORY_FILES,
        "entries_truncated": len(sensitive_rows) > MAX_BROWSER_INVENTORY_FILES,
        "entries": entries,
        "controlled_reveal_policy": "disabled-by-default",
        "raw_secret_reveal_allowed": False,
        "raw_secret_values_serialized": False,
        "raw_secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
        "secret_values_redacted_by_default": not bool(checks.get("raw_secret_values_extracted")),
        "strict_legal_warning_present": bool(checks.get("strict_legal_warning_present")),
        "scope_review_required": bool(checks.get("scope_review_required")),
        "reveal_audit_log_required": bool(sensitive_rows),
        "dpapi_keychain_integration": False,
        "browser_version_known_answer_validated": False,
        "passed_validation_check_ids": [
            check
            for check, passed in {
                "browser-secret-authority-manifest-emitted": True,
                "raw-secret-values-not-serialized": True,
                "raw-secret-values-not-extracted": not bool(checks.get("raw_secret_values_extracted")),
                "controlled-reveal-disabled": True,
                "strict-legal-warning-present": bool(checks.get("strict_legal_warning_present")),
                "per-store-source-viewer-locators": all(
                    entry.get("source_viewer_locator") for entry in entries
                ),
            }.items()
            if passed
        ],
        "failed_validation_check_ids": [
            "lawful-secret-reveal-authority-not-attached",
            "controlled-reveal-audit-log-required",
            "dpapi-keychain-known-answer-validation-required",
            BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        ]
        if sensitive_rows
        else [BROWSER_SECRET_TRUSTED_DIFF_BLOCKER],
        "commercial_blockers": [
            "lawful-secret-reveal-authority-not-attached",
            "controlled-reveal-audit-log-required",
            "dpapi-keychain-known-answer-validation-required",
            BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_browser_sha256(manifest)
    return manifest


def browser_secret_validation_slots(
    sensitive_store_count: int,
    *,
    checks: Mapping[str, object],
    authority_profile: Mapping[str, object],
    authority_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
) -> list[dict[str, object]]:
    """Every report-grade requirement as a slot; an open slot names its blocker."""

    def slot(slot_id: str, *, ready: bool, evidence: str, blocker_id: str, operator_action: str) -> dict[str, object]:
        return {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
            **({} if ready else {"blocker_id": blocker_id}),
            "operator_action": operator_action,
        }

    entries = authority_manifest.get("entries")
    if not isinstance(entries, list):
        entries = []
    per_store_locators_present = all(
        isinstance(entry, Mapping) and isinstance(entry.get("source_viewer_locator"), Mapping)
        for entry in entries
    )
    raw_secret_values_serialized = bool(authority_manifest.get("raw_secret_values_serialized"))
    raw_secret_values_extracted = bool(checks.get("raw_secret_values_extracted"))
    return [
        slot(
            "browser-secret-sensitive-store-inventory",
            ready=bool(sensitive_store_count),
            evidence=f"sensitive_store_count={sensitive_store_count}",
            blocker_id="browser-secret-sensitive-store-inventory-required",
            operator_action="Collect browser profile storage inventory before requesting any reveal authority.",
        ),
        slot(
            "browser-secret-redaction-boundary",
            ready=not raw_secret_values_extracted,
            evidence=f"raw_secret_values_extracted={raw_secret_values_extracted}",
            blocker_id="browser-secret-redaction-boundary-failed",
            operator_action="Remove raw secret values from generated artifacts and preserve only hashes/metadata.",
        ),
        slot(
            "browser-secret-no-raw-secret-serialization",
            ready=not raw_secret_values_serialized,
            evidence=f"raw_secret_values_serialized={raw_secret_values_serialized}",
            blocker_id="browser-secret-raw-secret-serialization-present",
            operator_action="Regenerate the report bundle with raw secret serialization disabled.",
        ),
        slot(
            "browser-secret-strict-legal-warning",
            ready=bool(checks.get("strict_legal_warning_present")),
            evidence=f"strict_legal_warning_present={bool(checks.get('strict_legal_warning_present'))}",
            blocker_id="browser-secret-strict-legal-warning-required",
            operator_action="Show the strict legal warning before opening sensitive browser stores.",
        ),
        slot(
            "browser-secret-authority-manifest",
            ready=bool(authority_manifest.get("manifest_sha256")),
            evidence=f"manifest_sha256={authority_manifest.get('manifest_sha256', '')}",
            blocker_id="browser-secret-authority-manifest-required",
            operator_action="Generate a per-store authority manifest with stable hash evidence.",
        ),
        slot(
            "browser-secret-per-store-source-viewer-locators",
            ready=per_store_locators_present and len(entries) == sensitive_store_count,
            evidence=f"locator_count={len(entries)} sensitive_store_count={sensitive_store_count}",
            blocker_id="browser-secret-source-viewer-locator-required",
            operator_action="Attach source viewer locators for each sensitive store before review.",
        ),
        slot(
            "browser-secret-controlled-reveal-default-deny",
            ready=authority_profile.get("controlled_reveal_policy") == "disabled-by-default"
            and not bool(authority_profile.get("raw_secret_reveal_allowed")),
            evidence=(
                f"controlled_reveal_policy={authority_profile.get('controlled_reveal_policy', '')} "
                f"raw_secret_reveal_allowed={bool(authority_profile.get('raw_secret_reveal_allowed'))}"
            ),
            blocker_id="browser-secret-controlled-reveal-default-deny-required",
            operator_action="Keep browser secret reveal disabled unless a scoped authority packet is attached.",
        ),
        slot(
            "browser-secret-lawful-authority-record",
            ready=False,
            evidence="lawful_authority_record_present=false",
            blocker_id="browser-secret-lawful-authority-record-required",
            operator_action="Attach a signed case-scope/legal authority record for any controlled reveal.",
        ),
        slot(
            "browser-secret-controlled-reveal-audit-log",
            ready=False,
            evidence="controlled_reveal_audit_log_present=false",
            blocker_id="browser-secret-controlled-reveal-audit-required",
            operator_action="Record per-store analyst, reason, timestamp, and output hash before revealing any secret.",
        ),
        slot(
            "browser-secret-dpapi-keychain-known-answer",
            ready=False,
            evidence="dpapi_keychain_known_answer_validated=false",
            blocker_id="browser-secret-dpapi-keychain-known-answer-required",
            operator_action="Validate DPAPI/keychain handling against lawful known-answer fixtures for the target OS.",
        ),
        slot(
            "browser-secret-browser-version-corpus",
            ready=False,
            evidence="browser_version_known_answer_validated=false",
            blocker_id="browser-secret-browser-version-corpus-required",
            operator_action="Attach browser-version-specific cookie/password/session known-answer corpus results.",
        ),
        slot(
            "browser-secret-rbac-controlled-reveal-workflow",
            ready=False,
            evidence="role_scoped_reveal_enforcement=false",
            blocker_id="browser-secret-rbac-enforcement-required",
            operator_action="Enforce role-scoped reveal approval before enabling any raw secret workflow.",
        ),
        slot(
            "browser-secret-trusted-authority-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
            operator_action="Attach a passing native-store, DPAPI/keychain, legal-authority, or audit-log trusted diff.",
        ),
        slot(
            "browser-secret-independent-review",
            ready=False,
            evidence="independent_review_signoff_present=false",
            blocker_id="browser-secret-independent-review-required",
            operator_action="Attach independent reviewer signoff before report-grade secret handling claims.",
        ),
    ]


def browser_secret_report_grade_validation_plan(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    storage_inventory: Sequence[Mapping[str, object]],
    checks: Mapping[str, object],
    authority_profile: Mapping[str, object],
    authority_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    sensitive_store_count = sum(1 for row in storage_inventory if row.get("sensitive"))
    trusted_diff = trusted_diff or {}
    validation_slots = browser_secret_validation_slots(
        sensitive_store_count,
        checks=checks,
        authority_profile=authority_profile,
        authority_manifest=authority_manifest,
        trusted_diff=trusted_diff,
    )
    ready_slot_count = sum(1 for item in validation_slots if item["status"] == "complete")
    plan: dict[str, object] = {
        "profile_version": BROWSER_SECRET_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 42,
        "gap_id": "#42",
        "batch_id": "commercial-uplift-041-045",
        "qc_prep_item_number": QC_PREP_BROWSER_SECRET_ITEM,
        "qc_prep_item_goal": QC_PREP_BROWSER_SECRET_GOAL,
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "sensitive_store_count": sensitive_store_count,
        "authority_manifest_sha256": str(authority_manifest.get("manifest_sha256") or ""),
        "raw_secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
        "raw_secret_values_serialized": bool(authority_manifest.get("raw_secret_values_serialized")),
        "controlled_reveal_policy": str(authority_profile.get("controlled_reveal_policy") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": len(validation_slots) - ready_slot_count,
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_slots": validation_slots,
        "blockers": sorted({str(item["blocker_id"]) for item in validation_slots if "blocker_id" in item}),
        "validation_commands": [
            "rapidtriage artifacts <mounted-profile-root> --kind browser --output browser-artifacts.json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-041-050-known-answer.json --limit 45 --json",
        ],
        "report_guidance": {
            "allowed_use": "browser-secret-store-inventory-triage-pivot",
            "forbidden_claims": [
                "passwords decrypted",
                "cookies revealed",
                "session tokens extracted",
                "browser secrets are report-defensible without authority/audit evidence",
            ],
            "required_disclaimer": (
                "Browser password/cookie/session stores are inventoried only. Do not reveal or report secret values "
                "without lawful authority, controlled audit, DPAPI/keychain validation, trusted diff, and independent review."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_browser_sha256(plan)
    return plan


def browser_secret_handling_assessment(checks: Mapping[str, object]) -> dict[str, object]:
    return {
        "status": "inventory-only-validation-required",
        "commercial_gap_ids": ["#42"],
        "qc_prep_item_numbers": [QC_PREP_BROWSER_SECRET_ITEM],
        "ready_for_court_report": False,
        "secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
        "blockers": [
            "password-cookie-session-secret-decryption-not-implemented",
            "case-scope-and-legal-authority-must-be-confirmed-before-secret-review",
            "browser-and-os-keychain-specific-known-answer-validation-required",
            BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        ],
        "recommended_validation": [
            "Use this inventory to identify candidate stores, then document legal authority before any external credential review.",
            "Validate password/cookie/session interpretation with browser-version and OS-keychain known-answer fixtures.",
        ],
    }


def browser_secret_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    checks = mapping_field(details, "secret_handling_validation_checks")
    assessment = mapping_field(details, "browser_secret_handling_assessment")
    authority_profile = mapping_field(details, "browser_secret_authority_profile")
    authority_manifest = mapping_field(details, "browser_secret_authority_manifest")
    report_grade_validation_plan = mapping_field(details, "browser_secret_report_grade_validation_plan")
    storage_inventory = details.get("storage_inventory")
    if not isinstance(storage_inventory, list):
        storage_inventory = []
    trusted_diff = mapping_field(details, "browser_secret_trusted_diff")
    controlled_reveal_disabled = authority_profile.get(
        "controlled_reveal_policy"
    ) == "disabled-by-default" and not authority_profile.get("raw_secret_reveal_allowed")
    controls = (
        ("raw-secret-values-redacted", not checks.get("raw_secret_values_extracted")),
        ("cookie-values-not-decrypted", not checks.get("cookie_values_decrypted")),
        ("password-values-not-decrypted", not checks.get("password_values_decrypted")),
        ("session-tokens-not-extracted", not checks.get("session_tokens_extracted")),
        ("strict_legal_warning_present", checks.get("strict_legal_warning_present")),
        ("scope_review_required", checks.get("scope_review_required")),
        ("inventory_only_mode", checks.get("inventory_only_mode")),
        ("browser-secret-authority-profile-present", authority_profile),
        ("browser-secret-authority-manifest-present", authority_manifest),
        ("raw-secret-values-not-serialized", authority_manifest.get("raw_secret_values_serialized") is False),
        ("browser-secret-report-grade-validation-plan-present", report_grade_validation_plan),
        (
            "browser-secret-report-grade-ready-slots",
            int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 7,
        ),
        ("controlled-reveal-disabled-by-default", controlled_reveal_disabled),
    )
    passed_control_ids = [control_id for control_id, passed in controls if passed]
    failed_control_ids = [control_id for control_id, passed in controls if not passed]
    return {
        "batch_id": "commercial-uplift-041-045",
        "item_numbers": [42],
        "qc_prep_item_numbers": [QC_PREP_BROWSER_SECRET_ITEM],
        "qc_prep_contracts": [dict(QC_PREP_BROWSER_SECRET_CONTRACT)],
        "implementation_track": "browser-secret-legal-gate",
        "reportability_decision": browser_secret_reportability_decision(
            checks=checks,
            failed_control_ids=failed_control_ids,
            commercial_blockers=list(assessment.get("blockers") or []),
            details=details,
            trusted_diff=trusted_diff,
        ),
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"browser:{details.get('browser', '')}",
            f"profile:{details.get('profile', '')}",
            f"browser_secret_report_grade_validation_plan_sha256:{report_grade_validation_plan.get('validation_plan_sha256', '')}",
        ],
        "browser_secret_authority_profile": dict(authority_profile),
        "browser_secret_authority_manifest": dict(authority_manifest),
        "browser_secret_report_grade_validation_plan": dict(report_grade_validation_plan),
        "passed_control_ids": passed_control_ids,
        "failed_control_ids": failed_control_ids,
        "trusted_diff": dict(trusted_diff) if trusted_diff else {
            "status": "missing",
            "blocker_id": BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
            "required_tools": sorted(BROWSER_SECRET_TRUSTED_TOOLS),
        },
        "commercial_blockers": list(assessment.get("blockers") or []),
        "large_data_controls": {
            "max_browser_inventory_files": MAX_BROWSER_INVENTORY_FILES,
            "max_browser_inventory_sample_files": MAX_BROWSER_INVENTORY_SAMPLE_FILES,
            "storage_inventory_count": int(details.get("inventory_count") or len(storage_inventory)),
            "sensitive_inventory_count": int(details.get("sensitive_inventory_count") or 0),
            "secret_values_redacted_by_default": not bool(checks.get("raw_secret_values_extracted")),
            "raw_secret_values_extracted": bool(checks.get("raw_secret_values_extracted")),
            "requires_scope_review": bool(checks.get("scope_review_required")),
            "dpapi_keychain_integration": False,
            "browser_secret_authority_profile_present": bool(authority_profile),
            "browser_secret_authority_manifest_present": bool(authority_manifest),
            "browser_secret_authority_manifest_hash": str(authority_manifest.get("manifest_sha256") or ""),
            "browser_secret_report_grade_validation_plan_present": bool(report_grade_validation_plan),
            "browser_secret_report_grade_validation_plan_hash": str(
                report_grade_validation_plan.get("validation_plan_sha256") or ""
            ),
            "browser_secret_report_grade_ready_slot_count": int(
                report_grade_validation_plan.get("ready_slot_count") or 0
            ),
            "browser_secret_report_grade_blocking_slot_count": int(
                report_grade_validation_plan.get("blocking_slot_count") or 0
            ),
            "raw_secret_values_serialized": bool(authority_manifest.get("raw_secret_values_serialized")),
            "per_store_reveal_entry_count": int(authority_manifest.get("entry_count") or 0),
            "controlled_reveal_disabled_by_default": controlled_reveal_disabled,
        },
        "reporting_status": "inventory-only-validation-required",
    }


def browser_secret_reportability_decision(
    *,
    checks: Mapping[str, object],
    failed_control_ids: Sequence[str],
    commercial_blockers: list[str],
    details: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = set(commercial_blockers)
    blockers.update(f"control:{item}" for item in failed_control_ids)
    trusted_diff = trusted_diff or {}
    if trusted_diff.get("status") != "pass":
        blockers.add(BROWSER_SECRET_TRUSTED_DIFF_BLOCKER)
    if not checks.get("scope_review_required"):
        blockers.add("case-scope-review-not-required-by-fixture-but-still-operator-owned")
    if not checks.get("inventory_only_mode"):
        blockers.add("inventory-only-mode-not-confirmed")
    authority_profile = mapping_field(details, "browser_secret_authority_profile")
    authority_manifest = mapping_field(details, "browser_secret_authority_manifest")
    report_grade_validation_plan = mapping_field(details, "browser_secret_report_grade_validation_plan")
    return {
        "profile_version": "browser-secret-reportability-decision-v1",
        "commercial_gap_ids": ["#42"],
        "qc_prep_item_number": QC_PREP_BROWSER_SECRET_ITEM,
        "qc_prep_item_goal": QC_PREP_BROWSER_SECRET_GOAL,
        "qc_prep_contract": dict(QC_PREP_BROWSER_SECRET_CONTRACT),
        "decision": "do-not-report-browser-secrets-as-decrypted-or-revealed",
        "allowed_use": "browser-secret-store-inventory-triage-pivot",
        "blockers": sorted(blockers),
        "failed_control_ids": list(failed_control_ids),
        "browser": str(details.get("browser") or ""),
        "profile": str(details.get("profile") or ""),
        "secret_values_redacted_by_default": not bool(checks.get("raw_secret_values_extracted")),
        "dpapi_keychain_integration": False,
        "browser_secret_authority_profile_present": bool(authority_profile),
        "browser_secret_authority_manifest_present": bool(authority_manifest),
        "browser_secret_report_grade_validation_plan_present": bool(report_grade_validation_plan),
        "browser_secret_report_grade_validation_plan_hash": str(
            report_grade_validation_plan.get("validation_plan_sha256") or ""
        ),
        "controlled_reveal_policy": str(authority_profile.get("controlled_reveal_policy") or ""),
        "raw_secret_reveal_allowed": bool(authority_profile.get("raw_secret_reveal_allowed")),
        "ready_for_court_report": False,
        "required_before_report": [
            "document legal authority and case scope before any reveal workflow",
            "validate DPAPI/keychain/browser-version handling with known-answer fixtures",
            "record analyst audit events for each controlled secret reveal",
            "attach a passing browser secret authority diff before reporting decrypted or revealed secret semantics",
        ],
    }
