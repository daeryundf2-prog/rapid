"""Validation checks, blockers and risk flags shared by cloud row normalizers."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping

from .._shared import normalize_key, optional_text


def cloud_iaas_risk_flags(provider: str, operation: str, row: Mapping[str, object]) -> list[str]:
    lowered_operation = operation.lower()
    lowered_row = json.dumps(row, ensure_ascii=False, default=str).lower()
    flags = ["iaas-audit-row"]
    if any(term in lowered_operation for term in ("delete", "disable", "detach", "revoke", "remove")):
        flags.append("destructive-cloud-action")
    if any(term in lowered_operation for term in ("createaccesskey", "putuserpolicy", "assumerole", "setiampolicy")):
        flags.append("identity-privilege-action")
    if any(term in lowered_row for term in ("accessdenied", "unauthorized", "denied")):
        flags.append("failed-or-denied-cloud-action")
    if provider == "aws-cloudtrail" and "root" in lowered_row:
        flags.append("aws-root-identity-reference")
    return flags


def cloud_validation_checks(row: Mapping[str, object], *, required: Iterable[str]) -> dict[str, object]:
    normalized_keys = {normalize_key(key) for key in row}
    return {
        "has_required_field_candidate": any(normalize_key(key) in normalized_keys for key in required),
        "normalized_key_count": len(normalized_keys),
        "provider_export_schema_validated": False,
        "original_export_hash_verified": False,
        "timezone_semantics_verified": False,
    }


def cloud_blockers(scope: str) -> list[str]:
    return [
        f"{scope} import is heuristic and fixture-backed; provider schema versions and export settings must be recorded.",
        "Deleted items, retention/eDiscovery semantics, timezone normalization, and provider-side audit completeness require independent validation.",
        "Use authorized provider exports/API collections only and preserve original export hashes before reporting.",
    ]


def cloud_text_risk_flags(subject: str, body: str) -> list[str]:
    lowered = f"{subject} {body}".lower()
    flags: list[str] = []
    if any(token in lowered for token in ("password", "otp", "credential", "wire", "invoice", "payment")):
        flags.append("sensitive-cloud-content")
    if any(token in lowered for token in ("incident", "malware", "phishing", "ransomware")):
        flags.append("incident-keyword")
    return flags


def cloud_file_risk_flags(name: str, url: str) -> list[str]:
    lowered = f"{name} {url}".lower()
    flags = ["cloud-file"]
    if any(token in lowered for token in ("share", "download", "public", "anonymous")):
        flags.append("sharing-or-download-context")
    # WHY: the file format lives at the end of the name or of the URL path; "{name} {url}" never ends in
    # ".zip" once a URL follows the name or the URL carries a ?query.
    reviewable = (".pst", ".ost", ".zip", ".7z", ".docx", ".xlsx", ".pdf")
    url_path = url.split("#", 1)[0].split("?", 1)[0]
    if name.lower().endswith(reviewable) or url_path.lower().endswith(reviewable):
        flags.append("reviewable-document-or-archive")
    return flags


def cloud_audit_risk_flags(operation: str, row: Mapping[str, object]) -> list[str]:
    lowered = f"{operation} {' '.join(optional_text(value) for value in row.values())}".lower()
    flags = ["cloud-audit"]
    if any(token in lowered for token in ("login", "loggedin", "signin", "sign-in", "failed", "mfa", "password")):
        flags.append("identity-security-event")
    if any(token in lowered for token in ("sharing", "download", "delete", "external")):
        flags.append("data-access-event")
    return flags
