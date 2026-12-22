"""Schema compatibility matrix per source, with a per-file cache of its hash input."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, MutableMapping, Sequence
from pathlib import Path

from ..constants import CHAT_APP_PROFILES, VENDOR_SCHEMA_REGISTRY
from ..detect import service_family
from ..helpers import (
    _gap_item_numbers,
    _matrix_item_numbers,
    _mobile_matrix_status,
    chat_app_blockers,
    chat_app_gap_ids,
    optional_text,
    stable_mobile_sha256,
)
from ..messengers import chat_app_profile

# WHY: The schema cache key must include every detail field that can change the matrix.
_SCHEMA_MATRIX_DETAIL_KEYS = (
    "service",
    "mobile_export_source_profile",
    "vendor_export_manifest_profile",
    "mobile_vendor_schema_mapper_manifest",
    "mobile_vendor_export_validation_plan",
    "ios_backup_root_profile",
    "ios_backup_scope_profile",
    "product_version",
    "manifest_row_count",
    "package",
    "bundle_id",
    "bundle",
    "app_id",
    "app_name",
    "version",
    "app_version",
    "schema_version",
)
_SCHEMA_MATRIX_VALIDATION_KEYS = (
    "required_backup_files_present",
    "encrypted_backup_unlocked",
    "values_redacted",
    "secrets_extracted",
)
_SCHEMA_MATRIX_CACHE_LIMIT = 64


class _SourceIndexSlot:
    """Stand-in for ``source_index`` when serializing a cached matrix once (``default=str``)."""

    def __str__(self) -> str:
        return "\x00rapidtriage-schema-matrix-source-index\x00"


def _schema_matrix_details(details: Mapping[str, object]) -> dict[str, object]:
    scoped = {key: details[key] for key in _SCHEMA_MATRIX_DETAIL_KEYS if key in details}
    validation_checks = details.get("validation_checks")
    if isinstance(validation_checks, Mapping):
        scoped["validation_checks"] = {
            key: validation_checks[key] for key in _SCHEMA_MATRIX_VALIDATION_KEYS if key in validation_checks
        }
    strategy_profile = details.get("chat_app_strategy_profile")
    if isinstance(strategy_profile, Mapping):
        scoped["chat_app_strategy_profile"] = {"selected_track": strategy_profile.get("selected_track")}
    if "risk_flags" in details:
        scoped["risk_flags"] = bool(details["risk_flags"])
    if "source_record_id" in details:
        scoped["source_record_id"] = bool(details["source_record_id"])
    return scoped


class _Unfrozen(Exception):
    pass


def _frozen(value: object) -> object:
    """Hashable form, equal only for values the matrix renders identically (types and order kept)."""
    value_type = type(value)
    if value_type in (str, int, bool) or value is None:
        return (value_type, value)
    if value_type is float:
        return (float, repr(value))
    if value_type is dict:
        return (dict, tuple((_frozen(key), _frozen(item)) for key, item in value.items()))  # type: ignore[union-attr]
    if value_type is list or value_type is tuple:
        return (value_type, tuple(_frozen(item) for item in value))  # type: ignore[union-attr]
    raise _Unfrozen


def _schema_matrix_sha256_parts(matrix: Mapping[str, object]) -> tuple[object, bytes] | None:
    """``stable_mobile_sha256`` of ``matrix`` split around its ``source_index`` value.

    Returns the hash state of the text before the value and the encoded text after it, or
    ``None`` when the split does not reproduce the real serialization.
    """
    probe = dict(matrix)
    probe["source_index"] = _SourceIndexSlot()
    slot = json.dumps(str(probe["source_index"]), ensure_ascii=False)
    parts = json.dumps(probe, ensure_ascii=False, sort_keys=True, default=str).split(slot)
    if len(parts) != 2:
        return None
    index_text = json.dumps(matrix["source_index"], ensure_ascii=False, sort_keys=True, default=str)
    if parts[0] + index_text + parts[1] != json.dumps(matrix, ensure_ascii=False, sort_keys=True, default=str):
        return None
    prefix = hashlib.sha256(parts[0].encode("utf-8", errors="replace"))
    return prefix, parts[1].encode("utf-8", errors="replace")


def build_mobile_schema_compatibility_matrix(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
    gap_ids: Sequence[str],
    source_cache: MutableMapping[object, tuple[dict[str, object], tuple[object, bytes] | None]] | None = None,
) -> dict[str, object]:
    """Schema compatibility matrix of one row.

    ``source_cache`` (one empty dict per source file, owned by the caller) reuses the matrix of an
    earlier row with the same inputs: only ``source_index`` and ``manifest_sha256`` are redone.
    With a cache, nested values belong to its template. The collector copies the result
    before exposing it in a mutable record.
    """
    scoped = _schema_matrix_details(details)
    key: object = None
    if source_cache is not None:
        try:
            key = _frozen(
                [
                    artifact_type,
                    source_tool,
                    source_format,
                    source_index is None,
                    dict(source_hashes),
                    str(source_path.resolve()),
                    list(gap_ids),
                    scoped,
                ]
            )
        except _Unfrozen:
            key = None
    entry = source_cache.get(key) if source_cache is not None and key is not None else None
    if entry is None:
        template = _schema_matrix_without_sha256(
            artifact_type=artifact_type,
            source_tool=source_tool,
            source_format=source_format,
            source_index=source_index,
            source_hashes=source_hashes,
            source_path=source_path,
            details=scoped,
            gap_ids=gap_ids,
        )
        if source_cache is None or key is None:
            return _schema_matrix_with_sha256(template)
        if len(source_cache) >= _SCHEMA_MATRIX_CACHE_LIMIT:
            source_cache.clear()
        entry = (template, _schema_matrix_sha256_parts(template))
        source_cache[key] = entry
    template, sha256_parts = entry
    matrix = dict(template)
    matrix["source_index"] = source_index
    if sha256_parts is None:
        return _schema_matrix_with_sha256(matrix)
    prefix, suffix = sha256_parts
    digest = prefix.copy()  # type: ignore[attr-defined]
    digest.update(
        json.dumps(source_index, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8", errors="replace")
    )
    digest.update(suffix)
    matrix["manifest_sha256"] = digest.hexdigest()
    return matrix


def _schema_matrix_with_sha256(matrix: dict[str, object]) -> dict[str, object]:
    matrix["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in matrix.items() if key != "manifest_sha256"}
    )
    return matrix


def _schema_matrix_without_sha256(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
    gap_ids: Sequence[str],
) -> dict[str, object]:
    """Matrix body; ``details`` is the ``_schema_matrix_details`` projection."""
    service = optional_text(details.get("service"))
    profile = chat_app_profile(service) if service else None
    source_profile = (
        details.get("mobile_export_source_profile")
        if isinstance(details.get("mobile_export_source_profile"), Mapping)
        else {}
    )
    vendor_manifest = (
        details.get("vendor_export_manifest_profile")
        if isinstance(details.get("vendor_export_manifest_profile"), Mapping)
        else {}
    )
    mapper_manifest = (
        details.get("mobile_vendor_schema_mapper_manifest")
        if isinstance(details.get("mobile_vendor_schema_mapper_manifest"), Mapping)
        else {}
    )
    validation_plan = (
        details.get("mobile_vendor_export_validation_plan")
        if isinstance(details.get("mobile_vendor_export_validation_plan"), Mapping)
        else {}
    )
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    matrix_rows: list[dict[str, object]] = []
    base_item_numbers = _gap_item_numbers(gap_ids)

    if "#26" in gap_ids:
        observed_artifacts = (
            source_profile.get("detected_artifact_types")
            if isinstance(source_profile.get("detected_artifact_types"), list)
            else []
        )
        registry_profile = source_profile.get("vendor_schema_registry_profile")
        schema_versions: list[str] = []
        if isinstance(registry_profile, Mapping):
            raw_versions = registry_profile.get("schema_versions")
            if isinstance(raw_versions, list):
                schema_versions = [optional_text(value) for value in raw_versions if optional_text(value)]
        for vendor, registry in sorted(VENDOR_SCHEMA_REGISTRY.items()):
            observed_vendor = vendor == source_tool
            metadata_complete = observed_vendor and all(
                bool(vendor_manifest.get(key))
                for key in ("vendor_tool_version", "source_hash_matches_manifest", "original_acquisition_hash_present")
            )
            matrix_rows.append(
                {
                    "row_id": f"vendor-export:{vendor}",
                    "scope": "vendor-export",
                    "item_number": 26,
                    "target": vendor,
                    "vendor_family": optional_text(registry.get("family") or vendor),
                    "observed_in_source": observed_vendor,
                    "source_tool_version": optional_text(
                        vendor_manifest.get("vendor_tool_version") or source_profile.get("vendor_tool_version")
                    )
                    if observed_vendor
                    else "",
                    "schema_versions": schema_versions if observed_vendor else [],
                    "source_format": source_format if observed_vendor else "",
                    "required_export_metadata": list(registry.get("required_export_metadata", ())),
                    "metadata_linkage_complete": bool(metadata_complete),
                    "expected_artifact_families": list(registry.get("expected_artifacts", ())),
                    "observed_artifact_types": observed_artifacts if observed_vendor else [],
                    "mapper_manifest_sha256": optional_text(mapper_manifest.get("manifest_sha256")) if observed_vendor else "",
                    "validation_plan_sha256": optional_text(validation_plan.get("manifest_sha256")) if observed_vendor else "",
                    "known_answer_validated": False,
                    "commercial_grade_ready": False,
                    "status": _mobile_matrix_status(False, observed_vendor),
                    "blockers": [
                        "per-vendor-version-schema-fixtures-required",
                        "trusted-vendor-mobile-export-diff-required",
                    ],
                }
            )
        artifact_mappers = mapper_manifest.get("artifact_mappers")
        if isinstance(artifact_mappers, list):
            for mapper in artifact_mappers:
                if not isinstance(mapper, Mapping):
                    continue
                observed_mapper = bool(mapper.get("observed"))
                matrix_rows.append(
                    {
                        "row_id": f"vendor-mapper:{optional_text(mapper.get('family'))}",
                        "scope": "vendor-artifact-mapper",
                        "item_number": 26,
                        "target": optional_text(mapper.get("family")),
                        "output_artifact_type": optional_text(mapper.get("output_artifact_type")),
                        "observed_in_source": observed_mapper,
                        "normalized_row_count": int(mapper.get("normalized_row_count") or 0),
                        "semantic_fields": list(mapper.get("semantic_fields", ())),
                        "known_answer_validated": False,
                        "commercial_grade_ready": False,
                        "status": _mobile_matrix_status(False, observed_mapper),
                        "blockers": [
                            "mapper-field-semantics-known-answer-required",
                            "deleted-record-semantics-known-answer-required",
                        ],
                    }
                )

    if artifact_type in {"ios-backup-file", "ios-backup-source", "ios-backup-metadata", "ios-keychain-inventory"}:
        root_profile = details.get("ios_backup_root_profile") if isinstance(details.get("ios_backup_root_profile"), Mapping) else {}
        scope_profile = details.get("ios_backup_scope_profile") if isinstance(details.get("ios_backup_scope_profile"), Mapping) else {}
        is_keychain = artifact_type == "ios-keychain-inventory"
        matrix_rows.append(
            {
                "row_id": "ios-backup:manifest-db",
                "scope": "ios-backup",
                "item_number": 27,
                "target": "Manifest.db / Info.plist / Status.plist",
                "observed_in_source": artifact_type != "ios-keychain-inventory",
                "product_version": optional_text(root_profile.get("product_version") or details.get("product_version")),
                "manifest_row_count": int(scope_profile.get("manifest_row_count") or details.get("manifest_row_count") or 0),
                "required_files_present": bool(root_profile.get("required_files_present") or validation_checks.get("required_backup_files_present")),
                "encrypted_backup_unlocked": bool(validation_checks.get("encrypted_backup_unlocked")),
                "commercial_grade_ready": False,
                "status": _mobile_matrix_status(False, artifact_type != "ios-keychain-inventory"),
                "blockers": [
                    "trusted-ios-backup-parser-diff-required",
                    "encrypted-backup-authority-review-required",
                ],
            }
        )
        matrix_rows.append(
            {
                "row_id": "ios-keychain:redacted-inventory",
                "scope": "ios-keychain",
                "item_number": 28,
                "target": "keychain inventory",
                "observed_in_source": is_keychain or bool(root_profile.get("keychain_file")),
                "values_redacted": bool(validation_checks.get("values_redacted", True)),
                "secrets_extracted": bool(validation_checks.get("secrets_extracted")),
                "lawful_authority_gate_required": True,
                "commercial_grade_ready": False,
                "status": _mobile_matrix_status(False, is_keychain or bool(root_profile.get("keychain_file"))),
                "blockers": [
                    "trusted-ios-keychain-inventory-diff-required",
                    "lawful-authority-and-controlled-reveal-audit-required",
                ],
            }
        )

    if artifact_type == "mobile-app":
        package = optional_text(details.get("package") or details.get("bundle_id") or details.get("bundle") or details.get("app_id"))
        matrix_rows.append(
            {
                "row_id": f"android-app-package:{package or 'unknown'}",
                "scope": "android-app-or-ios-bundle",
                "item_numbers": [29, 30],
                "target": package or optional_text(details.get("app_name") or "unknown"),
                "observed_in_source": True,
                "app_version": optional_text(details.get("version") or details.get("app_version")),
                "apk_or_app_data_inventory": True,
                "native_app_database_decoded": False,
                "permission_risk_model_present": bool(details.get("risk_flags")),
                "commercial_grade_ready": False,
                "status": "inventory-only-validation-required",
                "blockers": [
                    "android-backup-artifact-known-answer-required",
                    "apk-binary-manifest-and-data-schema-validation-required",
                ],
            }
        )

    if service:
        selected_services = {
            "KakaoTalk",
            "WhatsApp",
            "Telegram",
            "Signal",
            "LINE",
            "Discord",
            "Instagram",
            "WeChat",
        }
        for chat_profile in CHAT_APP_PROFILES:
            chat_service = optional_text(chat_profile.get("service"))
            if chat_service not in selected_services and chat_service != service:
                continue
            observed_chat = chat_service == service
            chat_gap_ids = chat_app_gap_ids(chat_service)
            blockers = chat_app_blockers(chat_service)
            if chat_service == "KakaoTalk":
                blockers = sorted(
                    {
                        *blockers,
                        "post-bigbang-known-answer-corpus-required",
                        "kakaotalk-version-and-memory-key-boundary-validation-required",
                    }
                )
            matrix_rows.append(
                {
                    "row_id": f"messenger-service:{service_family(chat_service)}",
                    "scope": "messenger-service",
                    "item_numbers": _gap_item_numbers(chat_gap_ids),
                    "target": chat_service,
                    "observed_in_source": observed_chat,
                    "aliases": list(chat_profile.get("aliases", ())),
                    "message_tables": list(chat_profile.get("message_tables", ())),
                    "source_tool": source_tool if observed_chat else "",
                    "app_version": optional_text(details.get("app_version")) if observed_chat else "",
                    "schema_version": optional_text(details.get("schema_version")) if observed_chat else "",
                    "strategy_track": optional_text(
                        (details.get("chat_app_strategy_profile") or {}).get("selected_track")
                        if isinstance(details.get("chat_app_strategy_profile"), Mapping)
                        else ""
                    )
                    if observed_chat
                    else "supported-profile",
                    "row_citation_present": bool(details.get("source_record_id") or source_index is not None) if observed_chat else False,
                    "known_answer_validated": False,
                    "commercial_grade_ready": False,
                    "status": _mobile_matrix_status(False, observed_chat),
                    "blockers": blockers,
                }
            )

    row_item_numbers = _matrix_item_numbers(matrix_rows, base_item_numbers)
    row_blockers = sorted(
        {
            str(blocker)
            for row in matrix_rows
            for blocker in row.get("blockers", [])
            if isinstance(blocker, str) and blocker
        }
    )
    scope = "mobile-record"
    if artifact_type == "mobile-export-source":
        scope = "vendor-export-source"
    elif service:
        scope = "messenger-service"
    elif artifact_type.startswith("ios-"):
        scope = "ios-backup-or-keychain"
    elif artifact_type == "mobile-app":
        scope = "mobile-app-package"
    matrix: dict[str, object] = {
        "profile_version": "mobile-schema-compatibility-matrix-v1",
        "scope": scope,
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": optional_text(source_hashes.get("sha256")),
        "gap_ids": list(gap_ids),
        "item_numbers": row_item_numbers,
        "service": service,
        "known_service_profile": profile is not None if service else False,
        "matrix_row_count": len(matrix_rows),
        "matrix_rows": matrix_rows,
        "coverage": {
            "vendor_export_rows": sum(1 for row in matrix_rows if row.get("scope") == "vendor-export"),
            "vendor_mapper_rows": sum(1 for row in matrix_rows if row.get("scope") == "vendor-artifact-mapper"),
            "messenger_service_rows": sum(1 for row in matrix_rows if row.get("scope") == "messenger-service"),
            "backup_or_keychain_rows": sum(1 for row in matrix_rows if str(row.get("scope", "")).startswith("ios-")),
            "android_or_app_rows": sum(1 for row in matrix_rows if row.get("scope") == "android-app-or-ios-bundle"),
            "observed_row_count": sum(1 for row in matrix_rows if row.get("observed_in_source")),
            "commercial_grade_row_count": sum(1 for row in matrix_rows if row.get("commercial_grade_ready")),
        },
        "reportability_decision": {
            "decision": "do-not-report-mobile-schema-as-commercial-complete",
            "allowed_use": "triage-schema-version-and-source-review-pivot",
            "blockers": row_blockers,
        },
        "commercial_grade_ready": False,
        "ready_for_court_report": False,
    }
    return matrix
