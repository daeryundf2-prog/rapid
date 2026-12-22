"""Validation matrix, report-grade assessment, review profiles and accuracy gates of account rows."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.forensic_accuracy import build_accuracy_gate
from .constants import (
    OS_ACCOUNT_DIFF_REQUIRED_FIELDS,
    OS_ACCOUNT_NATIVE_CAPABILITIES,
    OS_ACCOUNT_REPORT_GRADE_BLOCKERS,
    QC_PREP_SAM_SECURITY_SYSTEM_ITEM,
)
from .values import stable_os_account_json_sha256


def account_privilege_deep_parse_profile(
    *,
    artifact_scope: str,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    evidence_fields: Mapping[str, object],
) -> dict[str, object]:
    reportability_decision = os_account_reportability_decision(
        artifact_scope=artifact_scope,
        report_grade=report_grade,
        validation_checks=validation_checks,
    )
    return {
        "profile_version": "account-privilege-deep-parser-v1",
        "commercial_gap_id": "#6",
        "artifact_scope": artifact_scope,
        "target_artifacts": ["SAM", "SECURITY", "SYSTEM"],
        "current_decode_level": "partial-native-and-reg-export-correlation",
        "decoded_components": {
            "sam_f_value_export_candidate": bool(validation_checks.get("has_sam_f_value")),
            "sam_v_value_export_candidate": bool(validation_checks.get("has_sam_v_value")),
            "sam_fv_candidate_fields": bool(validation_checks.get("native_sam_fv_candidate_decoding_available")),
            "sam_v_layout_string_candidates": bool(validation_checks.get("has_decoded_sam_v_layout_fields")),
            "sam_alias_key_candidates": bool(
                validation_checks.get("has_builtin_alias_rid_candidate")
                or validation_checks.get("has_group_name")
                or validation_checks.get("has_group_name_candidate")
            ),
            "privilege_rights_export_mapping": bool(validation_checks.get("has_privilege") or evidence_fields.get("inherited_privilege_count")),
            "security_secret_metadata_inventory": bool(
                validation_checks.get("has_secret_name") or validation_checks.get("has_exported_values")
            ),
        },
        "not_yet_report_grade": {
            "full_os_version_sam_fv_layout": not OS_ACCOUNT_NATIVE_CAPABILITIES["full_os_version_sam_fv_layout_validation"],
            "sam_alias_member_binary_decode": not OS_ACCOUNT_NATIVE_CAPABILITIES["native_sam_alias_member_binary_decode"],
            "security_secret_decryption": not OS_ACCOUNT_NATIVE_CAPABILITIES["security_secret_decryption"],
            "domain_context_resolution": not OS_ACCOUNT_NATIVE_CAPABILITIES["domain_controller_context_resolution"],
            "transaction_log_replay": not OS_ACCOUNT_NATIVE_CAPABILITIES["transaction_log_replay"],
        },
        "evidence_fields": dict(evidence_fields),
        "reportability_decision": reportability_decision,
        "required_independent_checks": [
            "validate SAM F/V offsets and field semantics by Windows build",
            "decode SAM alias/member binary values for actual group membership",
            "replay SAM/SECURITY/SYSTEM transaction logs before final state claims",
            "cross-check privilege assignments with LSA policy/secedit output",
            "correlate local/domain SID context before admin-right conclusions",
        ],
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "report_grade_status": str(report_grade.get("status") or ""),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": list(report_grade.get("blockers") or []),
        "legal_handling": "SECURITY secrets are inventoried as metadata only; decryption requires explicit lawful authority and audit logging.",
    }


def sam_security_system_deep_parser_profile(
    *,
    artifact_scope: str,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    security_context: Mapping[str, object],
    evidence_fields: Mapping[str, object],
) -> dict[str, object]:
    return {
        "profile_version": "sam-security-system-deep-parser-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "item_number": 12,
        "qc_prep_item_number": QC_PREP_SAM_SECURITY_SYSTEM_ITEM,
        "qc_prep_item_goal": (
            "Deepen SAM/SECURITY/SYSTEM parsing for SAM F/V records, aliases, memberships, "
            "LSA metadata, privileges, services, ControlSets, and mounted devices."
        ),
        "artifact_scope": artifact_scope,
        "target_hives": ["SAM", "SECURITY", "SYSTEM"],
        "decoded_components": {
            "sam_f_value_metadata": bool(validation_checks.get("has_sam_f_value")),
            "sam_v_value_metadata": bool(validation_checks.get("has_sam_v_value")),
            "account_lifecycle_timestamps": bool(
                validation_checks.get("has_created_timestamp") or validation_checks.get("has_last_logon_timestamp")
            ),
            "group_membership_hints": bool(security_context.get("inherited_privilege_count")),
            "privilege_assignment_hints": bool(validation_checks.get("has_privilege")),
            "lsa_secret_metadata_inventory": bool(
                validation_checks.get("has_secret_name") or validation_checks.get("has_exported_values")
            ),
            "current_control_set_context": bool(validation_checks.get("has_current_control_set")),
            "native_sam_alias_member_decode": bool(OS_ACCOUNT_NATIVE_CAPABILITIES["native_sam_alias_member_binary_decode"]),
            "security_secret_decryption": bool(OS_ACCOUNT_NATIVE_CAPABILITIES["security_secret_decryption"]),
            "transaction_log_replay": bool(OS_ACCOUNT_NATIVE_CAPABILITIES["transaction_log_replay"]),
        },
        "qc_prep_contract": {
            "implemented": [
                "SAM account RID/name key candidates",
                "SAM F/V value metadata and conservative timestamp/UAC/string candidates",
                "group/alias membership hints with SID tail correlation",
                "SECURITY LSA secret metadata inventory with protected values redacted",
                "privilege-rights export mapping and inherited privilege context",
                "SYSTEM CurrentControlSet, services, mounted devices, and USB storage hints",
            ],
            "usable_outputs": [
                "windows-account-lifecycle",
                "windows-sam-account-candidate",
                "windows-sam-group-candidate",
                "windows-security-policy-secret",
                "windows-service-configuration",
                "windows-mounted-device",
                "windows-privilege-assignment",
            ],
            "validated_by_current_tests": [
                "SAM F/V candidate field decoding",
                "normalized security context manifest hashing",
                "secret-value redaction policy",
                "admin/group/privilege risk flags",
            ],
            "not_report_grade_until": [
                "OS-version-specific SAM F/V layouts are fully validated",
                "SAM alias/member binary values are decoded natively",
                "SAM/SECURITY/SYSTEM LOG transaction replay is implemented or trusted-diff proven",
                "domain/local SID context is resolved",
            ],
        },
        "evidence_fields": dict(evidence_fields),
        "normalized_security_context_schema": {
            "fields": [
                "context_type",
                "principal",
                "name",
                "sid",
                "privilege",
                "service_name",
                "risk_flags",
                "citation",
            ],
            "row_count": int(evidence_fields.get("security_context_row_count") or 0),
            "secret_value_policy": "metadata-only-redacted",
            "safe_for_case_db_indexing": True,
        },
        "security_context_manifest_expected": True,
        "security_context_manifest_version": "sam-security-context-manifest-v1",
        "validation_profile_expected": True,
        "validation_profile_version": "sam-security-system-validation-profile-v1",
        "reportability_decision": os_account_reportability_decision(
            artifact_scope=artifact_scope,
            report_grade=report_grade,
            validation_checks=validation_checks,
        ),
        "legal_handling": {
            "security_secret_values_redacted": True,
            "secret_decryption_allowed_by_default": False,
            "authority_gate": "explicit-legal-authority-and-audited-secret-workflow-required",
        },
        "required_before_report": [
            "validate SAM F/V binary layouts by Windows build and account RID",
            "decode SAM alias/member binary values instead of relying only on name hints",
            "replay SAM/SECURITY/SYSTEM transaction logs before final account-state claims",
            "resolve domain/local SID context and ControlSet attribution",
            "diff account/group/privilege rows against Eric Zimmerman's Registry Explorer/RECmd or equivalent trusted output",
        ],
        "large_data_controls": {
            "row_is_account_scoped": True,
            "secrets_are_metadata_only": True,
            "safe_for_case_db_indexing": True,
        },
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": sorted(
            set(report_grade.get("blockers") or [])
            | {
                "sam-security-system-trusted-diff-required",
                "native-sam-alias-member-decode-required",
                "transaction-log-replay-required",
            }
        ),
    }


def os_account_reportability_decision(
    *,
    artifact_scope: str,
    report_grade: Mapping[str, object],
    validation_checks: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    if validation_checks.get("requires_legal_authorization") or validation_checks.get("has_secret_name"):
        blockers.add("security-secret-authority-gate-required")
    if not OS_ACCOUNT_NATIVE_CAPABILITIES["transaction_log_replay"]:
        blockers.add("sam-security-system-transaction-log-replay-required")
    return {
        "profile_version": "os-account-reportability-decision-v1",
        "commercial_gap_id": "#6",
        "artifact_scope": artifact_scope,
        "decision": "do-not-report-as-final-account-state",
        "allowed_use": "account-security-triage-pivot",
        "blockers": sorted(blockers),
        "secret_values_redacted": True,
        "requires_domain_context_review": not OS_ACCOUNT_NATIVE_CAPABILITIES["domain_controller_context_resolution"],
        "requires_transaction_log_replay": not OS_ACCOUNT_NATIVE_CAPABILITIES["transaction_log_replay"],
        "analyst_wording": (
            "Describe SAM/SECURITY/SYSTEM rows as account, group, privilege, or secret metadata candidates "
            "until native SAM binary attributes, SECURITY authority gates, domain context, and transaction logs are validated."
        ),
    }


def sam_security_system_validation_profile(
    *,
    artifact_scope: str,
    row_type: str,
    source_path: str,
    source_hashes: Mapping[str, str],
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    row_manifest_hash: str,
    evidence_fields: Mapping[str, object],
    security_context_manifest_hash: str = "",
) -> dict[str, object]:
    """Bind each SAM/SECURITY/SYSTEM row to the gates needed before testimony."""

    normalized_row_type = row_type.strip().lower() or "account"
    matrix = os_account_validation_matrix(validation_checks)
    passed_ids = [str(item.get("id")) for item in matrix if item.get("passed")]
    failed_ids = [str(item.get("id")) for item in matrix if not item.get("passed")]
    reportability = os_account_reportability_decision(
        artifact_scope=artifact_scope,
        report_grade=report_grade,
        validation_checks=validation_checks,
    )
    required_fields = list(OS_ACCOUNT_DIFF_REQUIRED_FIELDS.get(normalized_row_type, ("row_type",)))
    profile: dict[str, object] = {
        "profile_version": "sam-security-system-validation-profile-v1",
        "commercial_gap_id": "#6",
        "artifact_scope": artifact_scope,
        "row_type": normalized_row_type,
        "validation_status": "validation-required",
        "allowed_use": "account-security-triage-pivot",
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "target_hives": ["SAM", "SECURITY", "SYSTEM"],
        },
        "row_manifest_hash": row_manifest_hash,
        "security_context_manifest_hash": security_context_manifest_hash,
        "trusted_diff_contract": {
            "required_fields_for_row_type": required_fields,
            "trusted_tools": ["RECmd", "Registry Explorer", "RegRipper", "Windows API", "dedicated SAM parser"],
            "diff_required_before_report": True,
        },
        "decode_gate_status": {
            "sam_fv_candidate_decode_present": bool(
                validation_checks.get("has_sam_f_value")
                or validation_checks.get("has_sam_v_value")
                or validation_checks.get("native_sam_fv_candidate_decoding_available")
                or validation_checks.get("native_sam_fv_decoding_available")
            ),
            "sam_fv_report_grade_layout_validated": bool(validation_checks.get("native_sam_fv_report_grade")),
            "alias_member_binary_decoded": bool(OS_ACCOUNT_NATIVE_CAPABILITIES["native_sam_alias_member_binary_decode"]),
            "security_secret_decryption_available": bool(OS_ACCOUNT_NATIVE_CAPABILITIES["security_secret_decryption"]),
            "domain_context_resolved": bool(OS_ACCOUNT_NATIVE_CAPABILITIES["domain_controller_context_resolution"]),
            "transaction_log_replay_complete": bool(OS_ACCOUNT_NATIVE_CAPABILITIES["transaction_log_replay"]),
        },
        "authority_gate": {
            "secret_values_redacted": True,
            "secret_decryption_default": "disabled",
            "decryption_requires": "explicit lawful authority, controlled reveal, and immutable audit entry",
        },
        "validation_matrix": matrix,
        "passed_validation_ids": passed_ids,
        "failed_validation_ids": failed_ids,
        "reportability_decision": reportability,
        "commercial_grade_ready": False,
        "commercial_grade_blockers": sorted(
            set(report_grade.get("blockers") or [])
            | {
                "sam-security-system-trusted-diff-required",
                "full-native-sam-fv-layout-validation-required",
                "native-sam-alias-member-binary-decoding-required",
                "security-secret-authority-gate-required",
                "sam-security-system-transaction-log-replay-required",
            }
        ),
        "evidence_fields": dict(evidence_fields),
        "next_validation_steps": [
            "attach trusted SAM/SECURITY/SYSTEM diff with required row fields",
            "validate SAM F/V layout by Windows build and account RID",
            "decode alias/member binary attributes for group membership",
            "preserve SECURITY secrets as redacted metadata unless authority-gated decrypt evidence exists",
            "replay or independently validate SAM/SECURITY/SYSTEM transaction logs",
        ],
    }
    profile["profile_sha256"] = stable_os_account_json_sha256(
        {key: value for key, value in profile.items() if key != "profile_sha256"}
    )
    return profile


def os_account_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"cell_offset:{details.get('cell_offset', '')}",
    ]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")
    if details.get("sam_security_system_row_manifest_hash"):
        evidence_refs.append(f"row_manifest_sha256:{details.get('sam_security_system_row_manifest_hash')}")
    if details.get("sam_security_system_validation_profile_hash"):
        evidence_refs.append(
            f"validation_profile_sha256:{details.get('sam_security_system_validation_profile_hash')}"
        )

    satisfied: list[str] = []
    if (
        (details.get("user_name") and details.get("rid"))
        or checks.get("has_user_name_candidate")
        or checks.get("has_rid_candidate")
        or details.get("group_sid_candidates")
    ):
        satisfied.append("RID/name/SID consistency")
    if details.get("uac_flags") or checks.get("native_sam_fv_candidate_decoding_available"):
        satisfied.append("UAC flag decoding")
    if details.get("group_membership_hints") or details.get("member_sids") or details.get("group_sid_candidates"):
        satisfied.append("group alias membership reconstruction")
    security_context = (
        details.get("account_security_context") if isinstance(details.get("account_security_context"), Mapping) else {}
    )
    if details.get("privilege") or details.get("assigned_sids") or security_context.get("inherited_privilege_count"):
        satisfied.append("privilege assignment attribution")
    secret_metadata = details.get("secret_value_metadata") if isinstance(details.get("secret_value_metadata"), Mapping) else {}
    if secret_metadata or details.get("secret_name") or not OS_ACCOUNT_NATIVE_CAPABILITIES["security_secret_decryption"]:
        satisfied.append("secret-value redaction and authority gate")
    trusted_diff = (
        details.get("os_account_trusted_diff")
        if isinstance(details.get("os_account_trusted_diff"), Mapping)
        else {}
    )
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted SAM/SECURITY/SYSTEM diff pass")
    if details.get("sam_security_system_row_manifest_hash"):
        satisfied.append("stable SAM/SECURITY/SYSTEM row manifest")
    if details.get("sam_security_system_validation_profile_hash"):
        satisfied.append("SAM/SECURITY/SYSTEM validation profile")

    return [build_accuracy_gate(6, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def os_account_commercial_uplift_evidence(details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("os_account_validation_matrix") if isinstance(details.get("os_account_validation_matrix"), list) else []
    report_grade = (
        details.get("os_account_report_grade_assessment")
        if isinstance(details.get("os_account_report_grade_assessment"), Mapping)
        else {}
    )
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    profile = (
        details.get("account_privilege_deep_parse_profile")
        if isinstance(details.get("account_privilege_deep_parse_profile"), Mapping)
        else {}
    )
    trusted_diff = (
        details.get("os_account_trusted_diff")
        if isinstance(details.get("os_account_trusted_diff"), Mapping)
        else {}
    )
    return {
        "batch_id": "commercial-uplift-006-010",
        "item_numbers": [6],
        "qc_prep_item_numbers": [QC_PREP_SAM_SECURITY_SYSTEM_ITEM],
        "implementation_track": "native-parser-depth",
        "objective": "Expose SAM/SECURITY/SYSTEM account validation evidence and commercial blockers on #6 / QC-prep #21 account rows.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_index:{details.get('source_index', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"rid:{details.get('rid', '')}",
            f"row_manifest_sha256:{details.get('sam_security_system_row_manifest_hash', '')}",
            f"validation_profile_sha256:{details.get('sam_security_system_validation_profile_hash', '')}",
            f"security_context_manifest_sha256:{details.get('sam_security_context_manifest_hash', '')}",
        ],
        "sam_security_system_row_manifest_hash": str(details.get("sam_security_system_row_manifest_hash") or ""),
        "sam_security_system_validation_profile_hash": str(
            details.get("sam_security_system_validation_profile_hash") or ""
        ),
        "sam_security_context_manifest_hash": str(details.get("sam_security_context_manifest_hash") or ""),
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": dict(profile.get("reportability_decision") or {}),
        "trusted_diff": {
            "status": str(trusted_diff.get("status") or "not-attached"),
            "trusted_tool": str(trusted_diff.get("trusted_tool") or ""),
            "matched_count": int(trusted_diff.get("matched_count") or 0),
            "mismatch_count": int(trusted_diff.get("mismatch_count") or 0),
            "missing_in_trusted_count": int(trusted_diff.get("missing_in_trusted_count") or 0),
            "extra_in_trusted_count": int(trusted_diff.get("extra_in_trusted_count") or 0),
            "commercial_grade_evidence": bool(trusted_diff.get("commercial_grade_evidence")),
        },
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "large_data_controls": {
            "row_scope": "account-lifecycle-row",
            "secret_values_redacted": True,
            "native_sam_binary_decode_partial": True,
            "transaction_log_replay_required_for_commercial_claims": True,
        },
        "next_internal_step": "Finish native SAM alias/member binary reconstruction and SECURITY secret authority-gated decrypt validation.",
        "external_evidence_required": True,
    }


def os_account_validation_matrix(checks: Mapping[str, object]) -> list[dict[str, object]]:
    labels = {
        "regf_header_valid": ("SAM hive header", "critical"),
        "has_user_name_candidate": ("User-name candidate", "high"),
        "has_rid_candidate": ("RID candidate", "high"),
        "allocated_key_cell": ("Allocated key cell", "medium"),
        "has_group_name_candidate": ("Group-name candidate", "high"),
        "has_builtin_alias_rid_candidate": ("Builtin alias RID candidate", "high"),
        "has_group_name": ("Group name", "high"),
        "has_member_sid": ("Member SID", "high"),
        "has_member_name": ("Member name", "medium"),
        "has_privilege": ("Privilege name", "high"),
        "has_assigned_sid": ("Assigned SID", "high"),
        "has_secret_name": ("LSA secret name", "high"),
        "has_exported_values": ("LSA exported values", "medium"),
        "has_sam_f_value": ("SAM F value", "high"),
        "has_sam_v_value": ("SAM V value", "high"),
        "has_decoded_sam_f_timestamps": ("SAM F timestamp candidates", "medium"),
        "has_decoded_sam_f_uac": ("SAM F UAC candidate", "medium"),
        "has_decoded_sam_v_strings": ("SAM V string candidates", "medium"),
        "has_decoded_sam_v_layout_fields": ("SAM V layout string candidates", "medium"),
        "native_sam_fv_candidate_decoding_available": ("Native SAM F/V candidate decode", "medium"),
        "native_sam_fv_report_grade": ("Native SAM F/V report-grade decode", "critical"),
        "native_membership_reconstruction_available": ("Native membership reconstruction", "critical"),
        "security_secret_decryption_available": ("SECURITY secret decryption", "critical"),
        "secret_decryption_attempted": ("Secret decryption attempted", "critical"),
        "requires_second_parser_validation": ("Second parser validation", "high"),
        "requires_lsa_policy_validation": ("LSA policy validation", "high"),
        "requires_native_sam_alias_validation": ("Native SAM alias validation", "high"),
        "requires_sam_alias_member_binary_decoding": ("SAM alias member binary decode", "critical"),
        "requires_legal_authorization": ("Legal authorization required", "critical"),
    }
    matrix: list[dict[str, object]] = []
    for key, value in checks.items():
        if key.endswith("_count") or key in {"exported_value_count", "hashed_value_count", "timestamp_candidate_count"}:
            continue
        label, severity = labels.get(key, (key.replace("_", " "), "medium"))
        negative_requirement = key.startswith("requires_")
        passed = bool(value)
        if negative_requirement:
            passed = not bool(value)
        matrix.append(
            {
                "id": key.replace("_", "-"),
                "label": label,
                "passed": passed,
                "severity": severity,
                "detail": value,
            }
        )
    return matrix


def os_account_report_grade_assessment(
    validation_matrix: list[dict[str, object]],
    *,
    validation_required: bool,
    gap_ids: list[str],
    extra_blockers: list[str],
) -> dict[str, object]:
    failed = [str(item.get("id")) for item in validation_matrix if not item.get("passed")]
    blockers = set(OS_ACCOUNT_REPORT_GRADE_BLOCKERS)
    blockers.update(f"validation-check-failed:{item}" for item in failed)
    blockers.update(extra_blockers)
    if validation_required:
        blockers.add("os-account-validation-required")
    return {
        "report_grade_ready": False,
        "status": "validation-required" if failed else "triage-validated-report-grade-blocked",
        "blockers": sorted(blockers),
        "validated_strengths": [str(item.get("id")) for item in validation_matrix if item.get("passed")],
        "commercial_gap_ids": gap_ids,
        "next_validation_step": (
            "Validate account, group, privilege, and SECURITY findings with native SAM/SECURITY parsing, "
            "transaction logs, domain context, and a second trusted parser before final testimony."
        ),
    }
