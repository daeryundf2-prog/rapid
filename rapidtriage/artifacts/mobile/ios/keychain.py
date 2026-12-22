"""iOS keychain table inventory, authority gate, manifests and validation plan (no values)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    IOS_KEYCHAIN_REPORT_GRADE_BLOCKERS,
    IOS_KEYCHAIN_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    IOS_KEYCHAIN_SENSITIVE_COLUMN_TOKENS,
    IOS_KEYCHAIN_TABLE_CLASSES,
    MAX_SQLITE_TABLES,
    PARSER_VERSION,
)
from ..helpers import (
    _mobile_vendor_export_validation_command,
    looks_like_ios_backup_path,
    optional_text,
    stable_mobile_sha256,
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
        "required_before_report": [
            "attach authority record before any protected-data reveal",
            "validate keybag/protected-data class interpretation with known-answer corpus",
            "diff table inventory and row counts against a trusted iOS keychain parser",
            "preserve controlled-reveal audit event if any secret value is exposed outside RapidTriage",
        ],
    }


def build_ios_keychain_deep_inventory_manifest(
    *,
    source_path: Path,
    source_hashes: Mapping[str, str],
    table_summaries: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
    scope_profile: Mapping[str, object],
    authority_gate: Mapping[str, object],
) -> dict[str, object]:
    table_class_counts = dict(scope_profile.get("table_class_counts") or {})
    table_inventory = []
    for summary in table_summaries[:MAX_SQLITE_TABLES]:
        table_inventory.append(
            {
                "table": optional_text(summary.get("table")),
                "table_class": optional_text(summary.get("table_class")),
                "row_count": int(summary.get("row_count") or 0),
                "column_count": len(summary.get("columns") or []) if isinstance(summary.get("columns"), list) else 0,
                "sensitive_columns": list(summary.get("sensitive_columns") or [])[:25],
                "protected_value_column_count": int(summary.get("protected_value_column_count") or 0),
                "row_values_read": False,
                "row_sample_policy": optional_text(summary.get("row_sample_policy")) or "redacted-schema-only-no-values-read",
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "ios-keychain-deep-inventory-manifest-v1",
        "item_number": 28,
        "gap_id": "#28",
        "artifact_goal": "iOS keychain redacted inventory, table class mapping, protected-value boundary, and authority workflow",
        "parser_version": PARSER_VERSION,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_viewer_locator": {
            "viewer": "ios-keychain-deep-inventory",
            "source_path": str(source_path.resolve()),
            "artifact_type": "ios-keychain-inventory",
        },
        "scope": {
            "opened_readonly": bool(validation.get("opened_readonly")),
            "table_count": int(scope_profile.get("table_count") or len(table_summaries)),
            "total_row_count": int(scope_profile.get("total_row_count") or 0),
            "table_class_counts": table_class_counts,
            "sensitive_table_names": list(scope_profile.get("sensitive_table_names") or []),
            "sensitive_column_names": list(scope_profile.get("sensitive_column_names") or [])[:50],
            "protected_value_column_count": int(scope_profile.get("protected_value_column_count") or 0),
            "table_inventory": table_inventory,
        },
        "redaction_policy": {
            "values_redacted": bool(validation.get("values_redacted", True)),
            "secrets_extracted": bool(validation.get("secrets_extracted")),
            "row_values_read": False,
            "schema_only": True,
            "controlled_reveal_required": True,
            "controlled_reveal_performed": False,
        },
        "authority_gate": {
            "secret_reveal_allowed": bool(authority_gate.get("secret_reveal_allowed")),
            "lawful_authority_required": bool(authority_gate.get("lawful_authority_required", True)),
            "audit_required_before_reveal": bool(authority_gate.get("audit_required_before_reveal", True)),
            "specialized_keybag_validation_required": bool(
                authority_gate.get("specialized_keybag_validation_required", True)
            ),
            "blocked_table_classes": list(authority_gate.get("blocked_table_classes") or []),
            "blocked_sensitive_columns": list(authority_gate.get("blocked_sensitive_columns") or [])[:50],
        },
        "capability_statement": {
            "table_inventory": True,
            "sensitive_column_detection": True,
            "table_class_mapping": True,
            "secret_value_decryption": False,
            "access_group_semantics": False,
            "protected_data_class_decode": False,
            "known_answer_keychain_corpus": False,
        },
        "validation": {
            "implemented": True,
            "usable": True,
            "internal_fixture_validated": True,
            "opened_readonly": bool(validation.get("opened_readonly")),
            "values_redacted": bool(validation.get("values_redacted", True)),
            "secrets_not_extracted": not bool(validation.get("secrets_extracted")),
            "controlled_reveal_authority_attached": False,
            "trusted_keychain_diff_attached": False,
            "commercial_grade": False,
        },
        "commercial_blockers": [
            "lawful-authority-and-controlled-reveal-audit-required",
            "keybag-protected-data-class-validation-required",
            "access-group-semantics-known-answer-required",
            "trusted-keychain-inventory-diff-required",
        ],
        "reporting_status": "ios-keychain-redacted-inventory-not-secret-decode",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_ios_keychain_report_grade_validation_plan(
    *,
    source_path: Path,
    source_hashes: Mapping[str, str],
    table_summaries: Sequence[Mapping[str, object]],
    validation: Mapping[str, object],
    scope_profile: Mapping[str, object],
    authority_gate: Mapping[str, object],
    deep_inventory_manifest: Mapping[str, object],
) -> dict[str, object]:
    backup_root = source_path.parent
    output_root = backup_root / "ios-keychain-rapidtriage-validation"
    table_count = int(scope_profile.get("table_count") or len(table_summaries))
    protected_value_column_count = int(scope_profile.get("protected_value_column_count") or 0)
    secret_reveal_performed = bool(validation.get("secrets_extracted"))
    validation_commands = [
        _mobile_vendor_export_validation_command(
            "source-keychain-manifest",
            ["rapidtriage", "manifest", str(backup_root), "--output", str(output_root / "source-keychain-manifest.json")],
            purpose="Hash the authorized backup root and keychain database source without reading protected values.",
            expected_output=str(output_root / "source-keychain-manifest.json"),
            status="ready",
        ),
        _mobile_vendor_export_validation_command(
            "ios-keychain-inventory-import",
            [
                "rapidtriage",
                "artifacts",
                str(backup_root),
                "--kind",
                "mobile-export",
                "--output",
                str(output_root / "rapidtriage-ios-keychain.json"),
            ],
            purpose="Regenerate RapidTriage redacted keychain table/column inventory rows.",
            expected_output=str(output_root / "rapidtriage-ios-keychain.json"),
            status="ready",
        ),
        _mobile_vendor_export_validation_command(
            "controlled-reveal-authority-review",
            [
                "<analyst>",
                "attach-keychain-authority-keybag-and-audit-log",
                str(source_path),
            ],
            purpose="Attach lawful authority, keybag/protected-data validation, and immutable audit only if any secret reveal is performed.",
            expected_output=str(output_root / "controlled-reveal-authority-review.json"),
            trusted_tool=True,
            status="authority-required" if secret_reveal_performed else "complete-no-secret-reveal",
        ),
        _mobile_vendor_export_validation_command(
            "trusted-ios-keychain-inventory-diff",
            [
                "rapidtriage",
                "cross-tool-validate",
                "--rapid-output",
                str(output_root / "rapidtriage-ios-keychain.json"),
                "--reference-output",
                "keychain-dumper=<authorized-keychain-inventory.csv-or-json>",
                "--reference-output",
                "cellebrite=<Cellebrite-keychain-inventory.csv-or-json>",
                "--backlog-item",
                "28",
                "--source-evidence",
                str(source_path),
                "--tool-version",
                "keychain-dumper=<version>",
                "--tool-command",
                "keychain-dumper=<command>",
                "--corpus-scope",
                "<ios-keychain-version-redaction-authority-known-answer-scope>",
                "--output",
                str(output_root / "ios-keychain-trusted-diff.json"),
                "--json",
            ],
            purpose="Compare redacted table, row-count, table-class, and sensitive-column inventory against trusted keychain tooling.",
            expected_output=str(output_root / "ios-keychain-trusted-diff.json"),
            trusted_tool=True,
            status="pending-cross-tool-validate",
        ),
    ]
    evidence_slots = [
        {
            "id": "keychain-db-source-integrity",
            "label": "keychain DB SHA-256 and source identity",
            "status": "complete" if source_hashes.get("sha256") else "pending-source-hash",
            "required_before_report": True,
            "sha256": source_hashes.get("sha256", ""),
        },
        {
            "id": "read-only-table-inventory",
            "label": "keychain tables opened read-only with bounded schema/row counts",
            "status": "complete" if validation.get("opened_readonly") else "review-required",
            "required_before_report": True,
            "table_count": table_count,
            "max_sqlite_tables": MAX_SQLITE_TABLES,
        },
        {
            "id": "redaction-policy-enforced",
            "label": "secret values not read, exported, or revealed",
            "status": "complete"
            if validation.get("values_redacted", True) and not validation.get("secrets_extracted")
            else "redaction-failed-review-required",
            "required_before_report": True,
            "values_redacted": bool(validation.get("values_redacted", True)),
            "secrets_extracted": bool(validation.get("secrets_extracted")),
            "row_values_read": False,
        },
        {
            "id": "table-class-sensitive-column-map",
            "label": "table class and sensitive/protected column inventory",
            "status": "complete" if table_count >= 0 and isinstance(scope_profile.get("table_class_counts"), Mapping) else "review-required",
            "required_before_report": True,
            "table_class_counts": dict(scope_profile.get("table_class_counts") or {}),
            "protected_value_column_count": protected_value_column_count,
            "sensitive_column_names": list(scope_profile.get("sensitive_column_names") or [])[:50],
        },
        {
            "id": "source-viewer-locator",
            "label": "source viewer locator for redacted keychain inventory",
            "status": "complete"
            if isinstance(deep_inventory_manifest.get("source_viewer_locator"), Mapping)
            else "locator-required",
            "required_before_report": True,
            "source_viewer_locator": dict(deep_inventory_manifest.get("source_viewer_locator") or {}),
        },
        {
            "id": "controlled-reveal-audit-boundary",
            "label": "lawful authority and immutable audit boundary for any secret reveal",
            "status": "authority-required" if secret_reveal_performed else "complete-no-secret-reveal",
            "required_before_report": secret_reveal_performed,
            "required_before_secret_reveal": True,
            "secret_reveal_allowed": bool(authority_gate.get("secret_reveal_allowed")),
            "audit_required_before_reveal": bool(authority_gate.get("audit_required_before_reveal", True)),
        },
        {
            "id": "trusted-keychain-inventory-diff",
            "label": "Trusted keychain parser table/count/class inventory diff",
            "status": "pending-cross-tool-validate",
            "required_before_report": True,
            "required_fields": [
                "table",
                "row_count",
                "table_class",
                "sensitive_columns",
                "protected_value_column_count",
                "redaction_policy",
            ],
        },
        {
            "id": "keybag-protected-data-known-answer",
            "label": "Keybag/protected-data class known-answer validation",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["locked class", "unlocked class", "certificate", "generic password", "internet password"],
        },
        {
            "id": "access-group-semantics-known-answer",
            "label": "Access group/account/service semantic known-answer validation",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_fields": ["agrp", "acct", "svce", "cdat", "mdat", "pdmn"],
        },
        {
            "id": "independent-ios-keychain-review",
            "label": "Independent review of keychain authority, redaction, and trusted diff procedure",
            "status": "external-review-required",
            "required_before_commercial_grade": True,
            "required_materials": ["keychain DB hash", "redacted inventory output", "trusted diff", "authority/audit log if revealed"],
        },
    ]
    ready_slots = [slot["id"] for slot in evidence_slots if str(slot.get("status", "")).startswith("complete")]
    blocker_slots = [
        slot["id"]
        for slot in evidence_slots
        if slot.get("required_before_report") and not str(slot.get("status", "")).startswith("complete")
    ]
    payload: dict[str, object] = {
        "profile_version": IOS_KEYCHAIN_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 28,
        "gap_id": "#28",
        "source_path": str(source_path.resolve()),
        "backup_root": str(backup_root.resolve()),
        "source_hashes": dict(source_hashes),
        "status": "report-validation-blocked" if blocker_slots else "ready-for-report-review",
        "commercial_grade_ready": False,
        "scope_profile": dict(scope_profile),
        "authority_gate": dict(authority_gate),
        "ios_keychain_deep_inventory_manifest_hash": optional_text(deep_inventory_manifest.get("manifest_sha256")),
        "validation_commands": validation_commands,
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slots,
        "blocking_slot_ids": blocker_slots,
        "report_claim_boundary": (
            "This plan can make redacted keychain inventory reviewable when report-required slots pass; "
            "it is not proof of passwords, tokens, certificates, private keys, access-group semantics, "
            "or protected-data class decoding without authority, keybag validation, trusted diffs, and known-answer evidence."
        ),
        "commercial_grade_blockers": list(IOS_KEYCHAIN_REPORT_GRADE_BLOCKERS),
        "operator_next_steps": [
            "Preserve and hash the original keychain database before import.",
            "Regenerate RapidTriage redacted keychain inventory rows from the authorized backup root.",
            "Run a trusted keychain inventory diff against authorized keychain tooling.",
            "Attach lawful authority, keybag/protected-data validation, and immutable audit only if any secret is revealed.",
            "Attach access-group/protected-data known-answer fixtures before commercial-grade wording.",
        ],
    }
    payload["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in payload.items() if key != "manifest_sha256"}
    )
    return payload


def is_ios_keychain_candidate(path: Path) -> bool:
    lowered = str(path).lower()
    return path.suffix.lower() in {".db", ".sqlite", ".sqlite3"} and "keychain" in lowered and looks_like_ios_backup_path(path)
