"""Link accounts to groups, privileges and services without guessing an identity."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .constants import (
    BUILTIN_SID_NAMES,
    SAM_BUILTIN_GROUP_SIDS,
    SAM_GROUP_KEY,
    SERVICE_KEY,
)
from .keys import is_privileged_group_name, is_sam_user_key
from .risk import group_membership_risk_flags, privilege_risk_flags, service_risk_flags
from .values import rid_decimal


def normalized_group_memberships(groups: object) -> list[dict[str, object]]:
    if not isinstance(groups, dict):
        return []
    rows: list[dict[str, object]] = []
    for group in groups.values():
        if not isinstance(group, dict):
            continue
        member_sids = sorted(set(str(item) for item in list(group.get("member_sids") or []) if str(item)))
        member_names = sorted(set(str(item) for item in list(group.get("member_names") or []) if str(item)))
        group_name = str(group.get("group_name") or "")
        group_scope = SAM_GROUP_KEY.fullmatch(str(group.get("key") or ""))
        builtin = bool(group_scope and group_scope[1].lower() == r"builtin\aliases")
        rows.append(
            {
                "key": group.get("key", ""),
                "group_name": group_name,
                "member_sids": member_sids,
                "member_names": member_names,
                "member_count": max(len(member_sids), len(member_names)),
                "member_identifier_count": len(set(member_sids + [item.lower() for item in member_names])),
                "member_count_semantics": "estimated from exported SID/name lists; SID-to-name correlation is not proven without native SAM/domain validation",
                "membership_source_types": group_membership_source_types(member_sids, member_names),
                "group_sid_candidates": group_sid_candidates(group_name) if builtin else [],
                "privileged_group": builtin and is_privileged_group_name(group_name),
            }
        )
    return sorted(rows, key=lambda item: (str(item.get("group_name") or "").lower(), str(item.get("key") or "").lower()))


def group_membership_source_types(member_sids: list[str], member_names: list[str]) -> list[str]:
    source_types: list[str] = []
    if member_sids:
        source_types.append("member-sid")
    if member_names:
        source_types.append("member-name")
    return source_types


def group_sid_candidates(group_name: str) -> list[str]:
    sid = SAM_BUILTIN_GROUP_SIDS.get(normalize_group_name(group_name), "")
    return [sid] if sid else []


def normalize_group_name(group_name: str) -> str:
    for candidate in SAM_BUILTIN_GROUP_SIDS:
        if candidate.lower() == group_name.lower():
            return candidate
    return group_name


def privilege_principal_hints(item: Mapping[str, object]) -> list[dict[str, str]]:
    hints: list[dict[str, str]] = []
    for sid in item.get("assigned_sids", []) if isinstance(item.get("assigned_sids"), list) else []:
        sid_text = str(sid)
        principal = BUILTIN_SID_NAMES.get(sid_text, "")
        hints.append(
            {
                "sid": sid_text,
                "principal": principal,
                "principal_type": "builtin-alias" if principal else "sid",
            }
        )
    return hints


def group_memberships_for_account(
    groups: object, user_name: str, rid: str, sid: str, unique_name: bool, domain_sid: str,
) -> tuple[list[dict[str, object]], list[str]]:
    if not isinstance(groups, dict):
        return [], []
    unresolved: set[str] = set()
    matches: list[dict[str, object]] = []
    rid_number = rid_decimal(rid)
    for group in groups.values():
        if not isinstance(group, dict):
            continue
        member_sids = list(group.get("member_sids") or [])
        member_names = list(group.get("member_names") or [])
        name_match = user_name and any(str(item).lower() == user_name.lower() for item in member_names)
        group_scope = SAM_GROUP_KEY.fullmatch(str(group.get("key") or ""))
        if not group_scope:
            if name_match or (sid and sid in member_sids):
                unresolved.add("group-key-authority-unconfirmed")
            continue
        builtin = group_scope[1].lower() == r"builtin\aliases"
        match_types = []
        if sid:
            if sid in member_sids:
                match_types.append("sid")
            elif name_match:
                unresolved.add("group-member-sid-unconfirmed")
        elif name_match and not unique_name:
            unresolved.add("account-name-ambiguous")
        elif name_match and not group.get("member_sids_supplied") and not member_sids and rid_number:
            match_types.append("name")
        elif member_sids or group.get("member_sids_supplied"):
            # A RID identifies a principal only inside its own account domain.
            single_sid = str(group.get("single_member_sid") or "")
            if (name_match and len(member_names) == 1 and rid_number
                    and re.fullmatch(rf"S-1-5-21-(?:[0-9]+-){{3}}{rid_number}", single_sid)):
                if not domain_sid:
                    unresolved.add("account-domain-unconfirmed")
                elif single_sid == f"{domain_sid}-{rid_number}":
                    match_types.extend(["name", "rid-sid-tail"])
                else:
                    unresolved.add("account-domain-mismatch")
            else:
                unresolved.add("account-sid-unavailable")
        elif name_match:
            unresolved.add("account-identifier-incomplete")
        if match_types:
            matches.append(
                {
                    "group_name": group.get("group_name", ""),
                    "key": group.get("key", ""),
                    "match_type": match_types[0],
                    "match_types": match_types,
                    "member_sids": member_sids,
                    "member_names": member_names,
                    "group_sid_candidates": group_sid_candidates(str(group.get("group_name") or "")) if builtin else [],
                    "privileged_group": builtin and is_privileged_group_name(str(group.get("group_name") or "")),
                }
            )
    return sorted(matches, key=lambda item: str(item.get("group_name") or "")), sorted(unresolved)


def service_principal(value: str, local_hosts: set[str]) -> tuple[str, str]:
    # Quoted .reg strings escape the backslash in DOMAIN\name. Exports also
    # occur with the separator already decoded. Keep UPN authorities distinct.
    value = value.replace("\\\\", "\\").lower()
    if "\\" in value:
        authority, name = value.split("\\", 1)
        if not authority or not name or "\\" in name:
            return "", ""
        return ("." if local_hosts == {authority} else authority), name
    if value.count("@") == 1:
        name, authority = value.split("@")
        return ("@" + authority, name) if authority else ("", "")
    return "", value


def account_service_principal(account: Mapping[str, object], local_hosts: set[str]) -> tuple[str, str]:
    authority, user = service_principal(str(account.get("user_name") or ""), local_hosts)
    if is_sam_user_key(str(account.get("key") or "")):
        # SAM represents local accounts. A qualified name in this field is conflicting evidence.
        return ("." if not authority else ""), user
    return (authority if account.get("sid") else ""), user


def account_security_context(
    principal: tuple[str, str],
    unique_principal: bool,
    group_rows: list[dict[str, object]],
    hints: Mapping[str, object],
) -> dict[str, object]:
    privileges = hints.get("privilege_assignments") if isinstance(hints.get("privilege_assignments"), dict) else {}
    services = hints.get("services") if isinstance(hints.get("services"), dict) else {}
    lsa_locations = hints.get("lsa_policy_locations") if isinstance(hints.get("lsa_policy_locations"), dict) else {}
    group_sid_set = {
        str(sid)
        for group in group_rows
        for sid in group.get("group_sid_candidates", [])
        if str(sid)
    }
    inherited_privileges: list[dict[str, object]] = []
    for privilege in privileges.values():
        if not isinstance(privilege, Mapping):
            continue
        assigned_sids = [str(item) for item in privilege.get("assigned_sids", []) if str(item)]
        matched_sids = sorted(group_sid_set.intersection(assigned_sids))
        if not matched_sids:
            continue
        inherited_privileges.append(
            {
                "privilege": str(privilege.get("privilege") or ""),
                "via_group_sids": matched_sids,
                "via_groups": sorted(BUILTIN_SID_NAMES.get(sid, sid) for sid in matched_sids),
                "risk_flags": privilege_risk_flags(privilege),
            }
        )
    service_account_matches = []
    unresolved_reasons: set[str] = set()
    authority, user = principal
    host_names = hints["local_account_authorities"]
    for service in services.values():
        if not isinstance(service, Mapping):
            continue
        object_name = str(service.get("object_name") or "")
        service_authority, service_user = service_principal(object_name, host_names)
        if not user or service_user != user:
            continue
        key = str(service.get("key") or "")
        if not SERVICE_KEY.fullmatch(key):
            unresolved_reasons.add("service-key-authority-unconfirmed")
            continue
        if not unique_principal:
            unresolved_reasons.add("account-name-ambiguous")
            continue
        if not authority or not service_authority or authority != service_authority:
            unresolved_reasons.add("service-authority-unconfirmed")
            continue
        service_account_matches.append({
            "key": key,
            "service_name": str(service.get("service_name") or ""),
            "object_name": object_name,
            "image_path": str(service.get("image_path") or ""),
        })
    return {
        "privileged_group_count": sum(1 for group in group_rows if group.get("privileged_group")),
        "group_sid_candidates": sorted(group_sid_set),
        "inherited_privilege_count": len(inherited_privileges),
        "inherited_privileges": sorted(inherited_privileges, key=lambda item: str(item.get("privilege") or "")),
        "service_account_matches": service_account_matches[:25],
        "service_account_unresolved_reasons": sorted(unresolved_reasons),
        "service_account_match_count": len(service_account_matches),
        "lsa_sensitive_location_count": len(lsa_locations),
        "requires_native_sam_alias_validation": bool(group_rows),
        "requires_lsa_policy_validation": bool(privileges or lsa_locations),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "native-sam-alias-member-binary-decoding-required",
            "lsa-policy-native-validation-required",
        ],
    }


def normalized_account_security_context_rows(
    *,
    account: Mapping[str, object],
    group_rows: Sequence[Mapping[str, object]],
    security_context: Mapping[str, object],
) -> list[dict[str, object]]:
    user_name = str(account.get("user_name") or "")
    rid = str(account.get("rid") or "")
    rows: list[dict[str, object]] = []
    for group in group_rows:
        group_name = str(group.get("group_name") or "")
        group_sids = group.get("group_sid_candidates") if isinstance(group.get("group_sid_candidates"), list) else [""]
        for sid in group_sids:
            rows.append(
                {
                    "context_type": "group-membership-hint",
                    "principal": user_name,
                    "rid": rid,
                    "name": group_name,
                    "sid": str(sid),
                    "privileged": bool(group.get("privileged_group")),
                    "risk_flags": group_membership_risk_flags(dict(group)),
                    "citation": {"source": "SAM/Builtin/Alias export hint", "group_name": group_name},
                    "reportability": "triage-pivot",
                }
            )
    inherited = security_context.get("inherited_privileges")
    if isinstance(inherited, Sequence):
        for privilege in inherited:
            if not isinstance(privilege, Mapping):
                continue
            rows.append(
                {
                    "context_type": "inherited-privilege-hint",
                    "principal": user_name,
                    "rid": rid,
                    "privilege": str(privilege.get("privilege") or ""),
                    "via_groups": list(privilege.get("via_groups") or []),
                    "via_group_sids": list(privilege.get("via_group_sids") or []),
                    "risk_flags": list(privilege.get("risk_flags") or []),
                    "citation": {"source": "SECURITY/Privilege Rights export hint"},
                    "reportability": "triage-pivot",
                }
            )
    services = security_context.get("service_account_matches")
    if isinstance(services, Sequence):
        for service in services:
            if not isinstance(service, Mapping):
                continue
            rows.append(
                {
                    "context_type": "service-account-match",
                    "principal": user_name,
                    "rid": rid,
                    "service_name": str(service.get("service_name") or ""),
                    "object_name": str(service.get("object_name") or ""),
                    "image_path": str(service.get("image_path") or ""),
                    "risk_flags": service_risk_flags(service),
                    "citation": {"source": "SYSTEM/Services ObjectName export hint", "key": str(service.get("key") or "")},
                    "reportability": "triage-pivot",
                }
            )
    if int(security_context.get("lsa_sensitive_location_count") or 0):
        rows.append(
            {
                "context_type": "lsa-sensitive-location-summary",
                "principal": user_name,
                "rid": rid,
                "count": int(security_context.get("lsa_sensitive_location_count") or 0),
                "secret_values_redacted": True,
                "risk_flags": ["lsa-sensitive-location"],
                "citation": {"source": "SECURITY/Policy/Secrets metadata inventory"},
                "reportability": "metadata-only",
            }
        )
    return rows
