"""Compare account rows with the output of a trusted SAM parser."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .constants import (
    OS_ACCOUNT_DIFF_COMPARE_FIELDS,
    OS_ACCOUNT_DIFF_REQUIRED_FIELDS,
    OS_ACCOUNT_TRUSTED_TOOL_HINTS,
)


def build_os_account_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    """Compare SAM/SECURITY/SYSTEM account rows against a trusted parser/export."""

    tool_name = str(trusted_tool or "").strip()
    rapid_by_key = {
        key: normalized
        for row in rapid_rows
        for key, normalized in [_normalize_os_account_row(row)]
        if key
    }
    trusted_by_key = {
        key: normalized
        for row in trusted_rows
        for key, normalized in [_normalize_os_account_row(row)]
        if key
    }
    missing_in_trusted = sorted(key for key in rapid_by_key if key not in trusted_by_key)
    extra_in_trusted = sorted(key for key in trusted_by_key if key not in rapid_by_key)
    missing_required_fields = {
        f"rapid:{key}": missing
        for key, row in rapid_by_key.items()
        for missing in [_missing_required_os_account_fields(row)]
        if missing
    }
    missing_required_fields.update(
        {
            f"trusted:{key}": missing
            for key, row in trusted_by_key.items()
            for missing in [_missing_required_os_account_fields(row)]
            if missing
        }
    )
    mismatches: list[dict[str, object]] = []
    matched_count = 0
    for key in sorted(set(rapid_by_key) & set(trusted_by_key)):
        rapid = rapid_by_key[key]
        trusted = trusted_by_key[key]
        field_diffs = []
        for field in OS_ACCOUNT_DIFF_COMPARE_FIELDS:
            left = rapid.get(field, "")
            right = trusted.get(field, "")
            if left or right:
                if left != right:
                    field_diffs.append({"field": field, "rapid": left, "trusted": right})
        if field_diffs:
            mismatches.append({"row_key": key, "field_diffs": field_diffs})
        else:
            matched_count += 1

    status = "pass"
    if not tool_name or not rapid_by_key or not trusted_by_key:
        status = "not-enough-evidence"
    elif missing_in_trusted or extra_in_trusted or mismatches:
        status = "diffs-present"
    normalized_tool = re.sub(r"[^a-z0-9]+", "", tool_name.lower())
    trusted_tool_recognized = any(hint in normalized_tool for hint in OS_ACCOUNT_TRUSTED_TOOL_HINTS)
    uses_rapidtriage_artifact_rows = any(isinstance(row.get("details"), Mapping) for row in rapid_rows)
    passed_decision = "os-account-diff-passed" if uses_rapidtriage_artifact_rows else "account-diff-passed"
    commercial_grade_evidence = status == "pass" and trusted_tool_recognized and not missing_required_fields
    blockers = [] if commercial_grade_evidence else ["sam-security-system-trusted-diff-required"]
    if missing_required_fields:
        blockers.append("os-account-trusted-field-coverage-required")
    return {
        "profile_version": "os-account-trusted-diff-v1",
        "trusted_tool": tool_name,
        "trusted_tool_recognized": trusted_tool_recognized,
        "compare_fields": list(OS_ACCOUNT_DIFF_COMPARE_FIELDS),
        "required_fields_by_row_type": {key: list(value) for key, value in OS_ACCOUNT_DIFF_REQUIRED_FIELDS.items()},
        "field_coverage": {
            "rapid_present_fields": sorted({field for row in rapid_by_key.values() for field, value in row.items() if value}),
            "trusted_present_fields": sorted({field for row in trusted_by_key.values() for field, value in row.items() if value}),
            "missing_required_fields": missing_required_fields,
        },
        "rapid_row_count": len(rapid_by_key),
        "trusted_row_count": len(trusted_by_key),
        "matched_count": matched_count,
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing_in_trusted),
        "extra_in_trusted_count": len(extra_in_trusted),
        "status": status,
        "commercial_grade_evidence": commercial_grade_evidence,
        "missing_in_trusted": missing_in_trusted[:100],
        "extra_in_trusted": extra_in_trusted[:100],
        "mismatches": mismatches[:100],
        "reportability_decision": {
            "decision": passed_decision if commercial_grade_evidence else "do-not-use-os-account-row-as-final",
            "allowed_use": (
                "support report-grade account/group/privilege assertions with attached corpus/signoff"
                if commercial_grade_evidence
                else "triage-only account pivot until SAM/SECURITY/SYSTEM trusted diff is clean"
            ),
            "blockers": sorted(set(blockers)),
        },
    }


def _normalize_os_account_row(row: Mapping[str, object]) -> tuple[str, dict[str, str]]:
    payload = _os_account_row_payload(row)
    row_type = os_account_row_type(row, payload)
    normalized = {
        "row_type": row_type,
        "user_name": str(payload.get("user_name") or payload.get("account_name") or "").strip().lower(),
        "sid": str(payload.get("sid") or payload.get("user_sid") or payload.get("account_sid") or "").strip().lower(),
        "rid": _normalize_rid(
            payload.get("rid")
            or payload.get("rid_decimal")
            or payload.get("account_rid")
            or payload.get("rid_candidate")
            or ""
        ),
        "uac_flags": _normalize_string_list(
            payload.get("uac_flags")
            or payload.get("user_account_control_flags")
            or payload.get("account_control_flags")
            or []
        ),
        "group_names": _normalize_string_list(payload.get("group_names") or payload.get("groups") or []),
        "assigned_privileges": _normalize_string_list(
            payload.get("assigned_privileges") or payload.get("privileges") or []
        ),
        "group_name": str(payload.get("group_name") or payload.get("group_name_candidate") or "").strip().lower(),
        "member_sids": _normalize_string_list(payload.get("member_sids") or payload.get("assigned_member_sids") or []),
        "member_names": _normalize_string_list(payload.get("member_names") or payload.get("assigned_member_names") or []),
        "privilege": str(payload.get("privilege") or payload.get("right") or "").strip().lower(),
        "assigned_sids": _normalize_string_list(payload.get("assigned_sids") or payload.get("assigned_principal_sids") or []),
        "secret_name": str(payload.get("secret_name") or payload.get("lsa_secret_name") or "").strip().lower(),
        "secret_values_redacted": _normalize_bool_text(
            payload.get("secret_values_redacted")
            or payload.get("protected_value_redacted")
            or payload.get("metadata_only")
            or payload.get("secret_redacted")
        ),
        "admin_hint": _normalize_bool_text(payload.get("admin_hint") or payload.get("is_admin") or payload.get("privileged_group")),
        "account_disabled_hint": _normalize_bool_text(
            payload.get("account_disabled_hint") or payload.get("disabled") or payload.get("is_disabled")
        ),
    }
    key = os_account_row_key(normalized)
    return key, normalized


def _os_account_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    if not details:
        return row
    flattened = dict(details)
    manifest = flattened.get("sam_security_system_row_manifest")
    if isinstance(manifest, Mapping):
        identity = manifest.get("identity") if isinstance(manifest.get("identity"), Mapping) else {}
        evidence = manifest.get("evidence_summary") if isinstance(manifest.get("evidence_summary"), Mapping) else {}
        for key, value in {**dict(identity), **dict(evidence)}.items():
            flattened.setdefault(key, value)
        if manifest.get("row_type"):
            flattened.setdefault("row_type", manifest["row_type"])
        reportability = manifest.get("reportability") if isinstance(manifest.get("reportability"), Mapping) else {}
        if reportability.get("secret_values_redacted") is not None:
            flattened.setdefault("secret_values_redacted", reportability["secret_values_redacted"])
    for key, value in row.items():
        if key == "details":
            continue
        flattened.setdefault(key, value)
    return flattened


def os_account_row_type(row: Mapping[str, object], payload: Mapping[str, object]) -> str:
    artifact_type = str(row.get("artifact_type") or payload.get("artifact_type") or "").lower()
    manifest_row_type = str(payload.get("row_type") or "").lower()
    if manifest_row_type in {"account", "group", "privilege", "secret"}:
        return manifest_row_type
    if "privilege" in artifact_type or payload.get("privilege") or payload.get("right") or payload.get("assigned_principal_sids"):
        return "privilege"
    if "group" in artifact_type or payload.get("group_name") or payload.get("group_name_candidate"):
        return "group"
    if "secret" in artifact_type or payload.get("secret_name"):
        return "secret"
    return "account"


def os_account_row_key(normalized: Mapping[str, str]) -> str:
    row_type = str(normalized.get("row_type") or "account")
    if row_type == "privilege":
        return f"privilege:{normalized.get('privilege', '')}"
    if row_type == "group":
        return f"group:{normalized.get('group_name', '') or normalized.get('rid', '')}"
    if row_type == "secret":
        return f"secret:{normalized.get('secret_name', '')}"
    return f"account:{normalized.get('rid', '') or normalized.get('user_name', '')}"


def _missing_required_os_account_fields(normalized: Mapping[str, str]) -> list[str]:
    row_type = str(normalized.get("row_type") or "account")
    missing: list[str] = []
    for field in OS_ACCOUNT_DIFF_REQUIRED_FIELDS.get(row_type, ("row_type",)):
        if not normalized.get(field):
            missing.append(field)
    return missing


def _normalize_rid(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]{8}", text):
        return str(int(text, 16))
    return text.lower()


def _normalize_string_list(value: object) -> str:
    values: list[str] = []
    if isinstance(value, str):
        values = [part.strip() for part in re.split(r"[,;|]", value) if part.strip()]
    elif isinstance(value, Sequence):
        values = [str(item).strip() for item in value if str(item).strip()]
    return "|".join(sorted({item.lower() for item in values}))


def _normalize_bool_text(value: object) -> str:
    if value in (None, ""):
        return ""
    return str(bool(value)).lower()
