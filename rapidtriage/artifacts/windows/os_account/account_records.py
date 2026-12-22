"""Account lifecycle rows of a .reg export."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..common import build_forensic_review
from .constants import OS_ACCOUNT_NATIVE_CAPABILITIES
from .keys import is_sam_user_key
from .manifests import sam_security_context_manifest
from .principals import (
    account_security_context,
    account_service_principal,
    group_memberships_for_account,
    normalized_account_security_context_rows,
)
from .reg_hints import consolidate_account_lifecycle_hints
from .review import (
    account_privilege_deep_parse_profile,
    os_account_commercial_uplift_evidence,
    os_account_report_grade_assessment,
    os_account_validation_matrix,
    sam_security_system_deep_parser_profile,
)
from .risk import account_lifecycle_risk_flags
from .rows import reg_export_record, row_review
from .values import rid_decimal

LIFECYCLE_SCOPE = "account-lifecycle-security-context"


def build_account_lifecycle_records(path: Path, hints: dict[str, object], source_hashes: dict[str, str]) -> Iterable[ArtifactRecord]:
    accounts = hints.get("account_lifecycle_hints") if isinstance(hints.get("account_lifecycle_hints"), dict) else {}
    groups = hints.get("group_memberships") if isinstance(hints.get("group_memberships"), dict) else {}
    accounts = sorted(consolidate_account_lifecycle_hints(accounts),
                      key=lambda item: (str(item.get("user_name") or ""), str(item.get("rid") or "")))
    name_counts = Counter(str(account.get("user_name") or "").lower() for account in accounts)
    local_hosts = hints["local_account_authorities"]
    principals = [account_service_principal(account, local_hosts) for account in accounts]
    principal_counts = Counter(principals)
    domain_sids = hints["sam_domain_sids"]
    domain_sid = next(iter(domain_sids)) if len(domain_sids) == 1 else ""
    source_path = str(path.resolve())
    for index, account in enumerate(accounts):
        user_name = str(account.get("user_name") or "")
        rid = str(account.get("rid") or "")
        group_rows, unresolved_reasons = group_memberships_for_account(
            groups,
            user_name,
            rid if is_sam_user_key(str(account.get("key") or "")) else "",
            str(account.get("sid") or ""),
            name_counts[user_name.lower()] == 1,
            domain_sid,
        )
        principal = principals[index]
        security_context = account_security_context(principal, principal_counts[principal] == 1, group_rows, hints)
        yield _account_lifecycle_record(
            source_path, source_hashes, index, account, group_rows, unresolved_reasons, security_context
        )


def _account_lifecycle_record(
    source_path: str,
    source_hashes: dict[str, str],
    index: int,
    account: dict[str, object],
    group_rows: list[dict[str, object]],
    unresolved_reasons: list[str],
    security_context: dict[str, object],
) -> ArtifactRecord:
    user_name = str(account.get("user_name") or "")
    rid = str(account.get("rid") or "")
    risk_flags = account_lifecycle_risk_flags(account, group_rows)
    security_context_rows = normalized_account_security_context_rows(
        account=account,
        group_rows=group_rows,
        security_context=security_context,
    )
    validation_checks = account_lifecycle_validation_checks(account, group_rows)
    report_grade = os_account_report_grade_assessment(
        os_account_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#6"],
        extra_blockers=[
            "full-native-sam-fv-layout-validation-required",
            "security-policy-secret-decryption-not-implemented",
            "domain-context-and-transaction-log-validation-required",
        ],
    )
    security_context_manifest = sam_security_context_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        account=account,
        security_context=security_context,
        security_context_rows=security_context_rows,
        validation_checks=validation_checks,
        report_grade=report_grade,
    )
    review = _account_row_review(
        source_path,
        source_hashes,
        account,
        group_rows,
        security_context,
        validation_checks=validation_checks,
        report_grade=report_grade,
        context_row_count=len(security_context_rows),
        context_manifest_hash=security_context_manifest["manifest_sha256"],
    )
    deep_parse_profile, sam_security_system_profile = _account_parse_profiles(
        account,
        group_rows,
        security_context,
        validation_checks=validation_checks,
        report_grade=report_grade,
        context_row_count=len(security_context_rows),
    )
    return reg_export_record(
        source_path,
        source_hashes,
        index,
        {
            "key": account.get("key", ""),
            "user_name": user_name,
            "rid": rid,
            "rid_decimal": rid_decimal(rid),
            "sid": str(account.get("sid") or ""),
            "group_membership_unresolved_reasons": unresolved_reasons,
            "profile_path": account.get("profile_path", ""),
            "created_at": account.get("created_at", ""),
            "last_logon_at": account.get("last_logon_at", ""),
            "password_last_set_at": account.get("password_last_set_at", ""),
            "account_disabled_hint": bool(account.get("account_disabled_hint")),
            "admin_hint": bool(account.get("admin_hint")),
            "uac_flags": list(account.get("uac_flags") or []),
            "sam_binary_fields": dict(account.get("sam_binary_fields") or {}),
            "group_membership_hints": group_rows,
            "account_security_context": security_context,
            "normalized_security_context_rows": security_context_rows,
            "normalized_security_context_row_count": len(security_context_rows),
            "sam_security_context_manifest": security_context_manifest,
            "sam_security_context_manifest_hash": security_context_manifest["manifest_sha256"],
            "sam_security_system_row_manifest": review["sam_security_system_row_manifest"],
            "sam_security_system_row_manifest_hash": review["sam_security_system_row_manifest_hash"],
            "sam_security_system_validation_profile": review["sam_security_system_validation_profile"],
            "sam_security_system_validation_profile_hash": review["sam_security_system_validation_profile_hash"],
            "parser_confidence": account_lifecycle_confidence(account, group_rows),
            "evidence_strength": "account-lifecycle-registry-export",
            "validation_required": True,
            "validation_checks": validation_checks,
            "os_account_validation_matrix": review["os_account_validation_matrix"],
            "os_account_report_grade_assessment": report_grade,
            "core_accuracy_gates": review["core_accuracy_gates"],
            "commercial_uplift_evidence": os_account_commercial_uplift_evidence(
                {
                    **review,
                    "source_path": source_path,
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "rid": rid,
                    "account_privilege_deep_parse_profile": deep_parse_profile,
                    "sam_security_context_manifest_hash": security_context_manifest["manifest_sha256"],
                }
            ),
            "os_account_native_capabilities": OS_ACCOUNT_NATIVE_CAPABILITIES,
            "account_privilege_deep_parse_profile": deep_parse_profile,
            "sam_security_system_deep_parser_profile": sam_security_system_profile,
            "account_reportability_decision": deep_parse_profile["reportability_decision"],
            "forensic_review": build_forensic_review(
                gap_id="#6",
                artifact_goal="SAM/SECURITY/SYSTEM account and privilege context",
                primary_evidence=[
                    f"user={user_name}" if user_name else "",
                    f"rid={rid}" if rid else "",
                    f"groups={len(group_rows)}",
                    f"inherited_privileges={security_context.get('inherited_privilege_count', 0)}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                commercial_grade_ready=False,
                caveats=[
                    "Native SAM F/V account structures are only partially decoded.",
                    "SECURITY secret decryption and transaction-log replay are not complete.",
                ],
            ),
            "validation_guidance": "Validate account status, group membership, and timestamps against native SAM F/V records, SECURITY policy, and domain context before final testimony.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": risk_flags,
            "risk_score": min(100, len(risk_flags) * 20 + (20 if account.get("admin_hint") else 0)),
            "raw_preview": f"{user_name} {rid}".strip(),
        },
        parser="windows-account-lifecycle-reg-export",
        artifact_type="windows-account-lifecycle",
    )


def _account_row_review(
    source_path: str,
    source_hashes: dict[str, str],
    account: dict[str, object],
    group_rows: list[dict[str, object]],
    security_context: dict[str, object],
    *,
    validation_checks: dict[str, object],
    report_grade: dict[str, object],
    context_row_count: int,
    context_manifest_hash: str,
) -> dict[str, object]:
    user_name = str(account.get("user_name") or "")
    rid = str(account.get("rid") or "")
    binary_field_names = sorted((account.get("sam_binary_fields") or {}).keys())
    privilege_count = security_context.get("inherited_privilege_count", 0)
    return row_review(
        row_type="account",
        artifact_scope=LIFECYCLE_SCOPE,
        source_path=source_path,
        source_hashes=source_hashes,
        validation_checks=validation_checks,
        report_grade=report_grade,
        identity={
            "user_name": user_name,
            "rid": rid_decimal(rid),
            "rid_hex": rid,
            "sid": str(account.get("sid") or ""),
            "profile_path": account.get("profile_path", ""),
            "admin_hint": bool(account.get("admin_hint")),
            "account_disabled_hint": bool(account.get("account_disabled_hint")),
        },
        evidence={
            "sam_security_context_manifest_hash": context_manifest_hash,
            "group_count": len(group_rows),
            "normalized_security_context_row_count": context_row_count,
            "inherited_privilege_count": privilege_count,
            "sam_binary_field_names": binary_field_names,
            "uac_flags": list(account.get("uac_flags") or []),
        },
        evidence_fields={
            "user_name": user_name,
            "rid": rid,
            "group_count": len(group_rows),
            "security_context_row_count": context_row_count,
            "inherited_privilege_count": privilege_count,
            "sam_binary_field_names": list(binary_field_names),
        },
        gate_fields={
            "user_name": user_name,
            "rid": rid,
            "uac_flags": account.get("uac_flags"),
            "group_membership_hints": group_rows,
            "account_security_context": security_context,
        },
        security_context_manifest_hash=context_manifest_hash,
    )


def _account_parse_profiles(
    account: dict[str, object],
    group_rows: list[dict[str, object]],
    security_context: dict[str, object],
    *,
    validation_checks: dict[str, object],
    report_grade: dict[str, object],
    context_row_count: int,
) -> tuple[dict[str, object], dict[str, object]]:
    """The privilege deep-parse profile and the SAM/SECURITY/SYSTEM deep-parser profile."""
    user_name = str(account.get("user_name") or "")
    rid = str(account.get("rid") or "")
    counts = {
        "group_count": len(group_rows),
        "inherited_privilege_count": security_context.get("inherited_privilege_count", 0),
        "security_context_row_count": context_row_count,
    }
    deep_parse_profile = account_privilege_deep_parse_profile(
        artifact_scope=LIFECYCLE_SCOPE,
        validation_checks=validation_checks,
        report_grade=report_grade,
        evidence_fields={"user_name": user_name, "rid": rid, **counts},
    )
    sam_security_system_profile = sam_security_system_deep_parser_profile(
        artifact_scope=LIFECYCLE_SCOPE,
        validation_checks=validation_checks,
        report_grade=report_grade,
        security_context=security_context,
        evidence_fields={
            "user_name": user_name,
            "rid": rid,
            "profile_path": account.get("profile_path", ""),
            "sam_binary_field_names": sorted((account.get("sam_binary_fields") or {}).keys()),
            **counts,
        },
    )
    return deep_parse_profile, sam_security_system_profile


def account_lifecycle_confidence(account: dict[str, object], group_rows: list[dict[str, object]]) -> float:
    score = 0.58
    if account.get("user_name"):
        score += 0.08
    if account.get("rid"):
        score += 0.08
    if account.get("last_logon_at") or account.get("created_at"):
        score += 0.08
    if group_rows:
        score += 0.06
    return min(0.88, round(score, 2))


def account_lifecycle_validation_checks(account: dict[str, object], group_rows: list[dict[str, object]]) -> dict[str, object]:
    binary_fields = account.get("sam_binary_fields") if isinstance(account.get("sam_binary_fields"), dict) else {}
    f_field = binary_fields.get("F") if isinstance(binary_fields.get("F"), dict) else {}
    v_field = binary_fields.get("V") if isinstance(binary_fields.get("V"), dict) else {}
    return {
        "has_user_name": bool(account.get("user_name")),
        "has_rid": bool(account.get("rid")),
        "has_created_timestamp": bool(account.get("created_at")),
        "has_last_logon_timestamp": bool(account.get("last_logon_at")),
        "has_password_last_set_timestamp": bool(account.get("password_last_set_at")),
        "has_uac_flags": bool(account.get("uac_flags")),
        "has_group_membership_hint": bool(group_rows),
        "has_sam_f_value": "F" in binary_fields,
        "has_sam_v_value": "V" in binary_fields,
        "has_decoded_sam_f_timestamps": bool(f_field.get("decoded_timestamps")),
        "has_decoded_sam_f_uac": bool(f_field.get("user_account_control_flags")),
        "has_decoded_sam_v_strings": bool(v_field.get("string_candidates")),
        "has_decoded_sam_v_layout_fields": bool(v_field.get("layout_string_fields")),
        "native_sam_fv_candidate_decoding_available": bool(f_field.get("decoded") or v_field.get("decoded")),
        "native_sam_fv_report_grade": False,
        "requires_second_parser_validation": True,
    }
