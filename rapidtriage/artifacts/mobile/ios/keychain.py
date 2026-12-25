"""iOS keychain table inventory, authority gate, manifests and validation plan (no values)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    IOS_KEYCHAIN_SENSITIVE_COLUMN_TOKENS,
    IOS_KEYCHAIN_TABLE_CLASSES,
)
from ..helpers import (
    looks_like_ios_backup_path,
)


def build_ios_keychain_table_profile(table_name: str, columns: Sequence[str]) -> dict[str, object]:
    lowered_table = table_name.lower()
    sensitive_columns = [
        column
        for column in columns
        if any(token in column.lower() for token in IOS_KEYCHAIN_SENSITIVE_COLUMN_TOKENS)
    ]
    return {
        "profile_version": "ios-keychain-table-v1",
        "table": table_name,
        "table_class": IOS_KEYCHAIN_TABLE_CLASSES.get(lowered_table, "other-keychain-table"),
        "sensitive_columns": sorted(dict.fromkeys(sensitive_columns)),
        "protected_value_column_count": len(sensitive_columns),
    }


def build_ios_keychain_authority_gate(
    table_summaries: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
) -> dict[str, object]:
    blocked_table_classes = sorted(
        {
            str(summary.get("table_class") or IOS_KEYCHAIN_TABLE_CLASSES.get(str(summary.get("table") or "").lower(), "other-keychain-table"))
            for summary in table_summaries
            if int(summary.get("protected_value_column_count") or 0) > 0
            or str(summary.get("table") or "").lower() in IOS_KEYCHAIN_TABLE_CLASSES
        }
    )
    blocked_columns = sorted(
        {
            str(column)
            for summary in table_summaries
            for column in (summary.get("sensitive_columns") or [])
            if str(column)
        }
    )
    return {
        "profile_version": "ios-keychain-authority-gate-v1",
        "secret_reveal_allowed": False,
        "audit_required_before_reveal": True,
        "lawful_authority_required": True,
        "specialized_keybag_validation_required": True,
        "opened_readonly": bool(validation.get("opened_readonly")),
        "blocked_table_classes": blocked_table_classes[:25],
        "blocked_sensitive_columns": blocked_columns[:50],
        "default_action": "inventory-only-redact-values",
        "reason": "Keychain tables can contain passwords, tokens, keys, certificates, or account identifiers; RapidTriage records schema/row inventory only.",
        "required_before_reveal": [
            "case-level legal authority recorded",
            "analyst identity and reason captured in immutable audit log",
            "validated keybag/protected-data class handling attached",
            "known-answer fixture confirms decrypted value semantics",
        ],
    }


def build_ios_keychain_scope_profile(
    table_summaries: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
) -> dict[str, object]:
    total_rows = sum(int(summary.get("row_count") or 0) for summary in table_summaries)
    sensitive_tables = [
        str(summary.get("table"))
        for summary in table_summaries
        if str(summary.get("table") or "").lower() in {"genp", "inet", "cert", "keys"}
    ]
    column_names = sorted(
        {
            str(column)
            for summary in table_summaries
            for column in (summary.get("columns") or [])
            if str(column)
        }
    )
    table_class_counts: dict[str, int] = {}
    sensitive_column_names = sorted(
        {
            str(column)
            for summary in table_summaries
            for column in (summary.get("sensitive_columns") or [])
            if str(column)
        }
    )
    protected_value_column_count = 0
    for summary in table_summaries:
        table_class = str(summary.get("table_class") or IOS_KEYCHAIN_TABLE_CLASSES.get(str(summary.get("table") or "").lower(), "other-keychain-table"))
        table_class_counts[table_class] = table_class_counts.get(table_class, 0) + 1
        protected_value_column_count += int(summary.get("protected_value_column_count") or 0)
    return {
        "profile_version": "ios-keychain-scope-v1",
        "table_count": len(table_summaries),
        "total_row_count": total_rows,
        "sensitive_table_names": sensitive_tables,
        "table_class_counts": dict(sorted(table_class_counts.items())),
        "sensitive_column_names": sensitive_column_names[:50],
        "protected_value_column_count": protected_value_column_count,
        "column_sample": column_names[:50],
        "opened_readonly": bool(validation.get("opened_readonly")),
        "values_redacted": bool(validation.get("values_redacted", True)),
        "redaction_policy": {
            "values_redacted": bool(validation.get("values_redacted", True)),
            "secrets_extracted": bool(validation.get("secrets_extracted")),
            "column_names_only": True,
            "row_values_read": False,
            "reveal_requires_authority": True,
        },
        "secret_decryption_status": "not-performed",
        "access_group_semantics_status": "inventory-only",
        "controlled_reveal_required": True,
        "table_inventory_validation_status": "inventory-ready"
        if validation.get("opened_readonly") and bool(validation.get("values_redacted", True))
        else "review-required",
        "reporting_status": "redacted-inventory-validation-required",
    }


def is_ios_keychain_candidate(path: Path) -> bool:
    lowered = str(path).lower()
    return path.suffix.lower() in {".db", ".sqlite", ".sqlite3"} and "keychain" in lowered and looks_like_ios_backup_path(path)
