"""Account lifecycle rows of a .reg export."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from .keys import is_sam_user_key
from .principals import (
    account_security_context,
    account_service_principal,
    group_memberships_for_account,
    normalized_account_security_context_rows,
)
from .reg_hints import consolidate_account_lifecycle_hints
from .risk import account_lifecycle_risk_flags
from .rows import reg_export_record
from .values import rid_decimal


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
            "parser_confidence": account_lifecycle_confidence(account, group_rows),
            "evidence_strength": "account-lifecycle-registry-export",
            "validation_required": True,
            "validation_checks": validation_checks,
            "validation_guidance": "Validate account status, group membership, and timestamps against native SAM F/V records, SECURITY policy, and domain context before final testimony.",
            "risk_flags": risk_flags,
            "risk_score": min(100, len(risk_flags) * 20 + (20 if account.get("admin_hint") else 0)),
            "raw_preview": f"{user_name} {rid}".strip(),
        },
        parser="windows-account-lifecycle-reg-export",
        artifact_type="windows-account-lifecycle",
    )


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
        "requires_second_parser_validation": True,
    }
