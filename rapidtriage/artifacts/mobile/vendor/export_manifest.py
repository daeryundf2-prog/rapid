"""Vendor export manifest, schema registry and mapper profiles, and their validation plan."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.hash_cache import read_hashed_bytes
from ..constants import (
    FUNCTIONAL_EXPANSION_BATCH_ID,
    MAX_ROWS_PER_SOURCE,
    MOBILE_VENDOR_EXPORT_REPORT_GRADE_BLOCKERS,
    MOBILE_VENDOR_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    PARSER_VERSION,
    VENDOR_ARTIFACT_MAPPER_KEYS,
    VENDOR_SCHEMA_REGISTRY,
)
from ..helpers import (
    _mobile_vendor_export_validation_command,
    discover_vendor_export_manifest,
    first_value,
    normalize_keys,
    optional_text,
    source_record_id,
    stable_mobile_sha256,
)


def build_vendor_export_manifest_profile(
    path: Path,
    *,
    source_hashes: Mapping[str, str],
    source_tool: str,
    rows: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    manifest_path = discover_vendor_export_manifest(path)
    registry = VENDOR_SCHEMA_REGISTRY.get(source_tool, {})
    if manifest_path is None:
        return {
            "profile_version": "mobile-vendor-export-manifest-v1",
            "manifest_present": False,
            "source_tool": source_tool,
            "vendor_family": registry.get("family", source_tool),
            "required_export_metadata": list(registry.get("required_export_metadata", ())),
            "expected_sidecar_names": [
                path.with_suffix(path.suffix + ".export-metadata.json").name,
                path.with_suffix(path.suffix + ".manifest.json").name,
                "export-metadata.json",
                "export_manifest.json",
            ],
            "validation_status": "metadata-missing",
            "warnings": ["Vendor export metadata sidecar is missing; parser version, settings, and original acquisition hash are unverified."],
        }
    manifest_bytes, manifest_sha256 = read_hashed_bytes(manifest_path)
    profile: dict[str, object] = {
        "profile_version": "mobile-vendor-export-manifest-v1",
        "manifest_present": True,
        "manifest_path": str(manifest_path.resolve()),
        "manifest_sha256": manifest_sha256,
        "source_tool": source_tool,
        "vendor_family": registry.get("family", source_tool),
        "validation_status": "review-required",
        "warnings": [],
    }
    try:
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except UnicodeDecodeError:
            # WHY: Keep the digest of the original sidecar bytes when decoding a non-UTF-8 export for display.
            manifest = json.loads(manifest_bytes.decode("utf-8", errors="replace"))
            profile["warnings"] = ["Vendor export metadata sidecar was not valid UTF-8; decoded with replacement characters."]
    except json.JSONDecodeError as exc:
        profile.update({"parse_status": "failed", "error": str(exc), "warnings": ["Vendor export metadata sidecar is not valid JSON."]})
        return profile
    if not isinstance(manifest, Mapping):
        profile.update({"parse_status": "failed", "warnings": ["Vendor export metadata sidecar root must be a JSON object."]})
        return profile
    normalized_manifest = normalize_keys(manifest)
    source_sha256 = source_hashes.get("sha256", "")
    manifest_source_sha256 = optional_text(
        first_value(normalized_manifest, ("source_sha256", "export_sha256", "export_file_sha256", "file_sha256"))
    )
    original_hash = optional_text(
        first_value(
            normalized_manifest,
            ("original_acquisition_sha256", "device_acquisition_sha256", "image_sha256", "ufdr_sha256", "source_device_sha256"),
        )
    )
    version_keys = tuple(registry.get("version_keys", ()))
    vendor_tool_version = optional_text(first_value(normalized_manifest, (*version_keys, "vendor_tool_version", "tool_version")))
    parser_version = optional_text(first_value(normalized_manifest, ("parser_version", "export_parser_version", "schema_version")))
    export_settings = first_value(normalized_manifest, ("export_settings", "settings", "options", "export_options"))
    missing_required: list[str] = []
    for field in registry.get("required_export_metadata", ()):
        if field == "vendor_tool" and not optional_text(first_value(normalized_manifest, ("vendor_tool", "tool", "product"))) or field == "vendor_tool_version" and not vendor_tool_version or field == "export_settings" and not export_settings or field == "original_acquisition_sha256" and not original_hash:
            missing_required.append(field)
    source_hash_matches = bool(source_sha256 and manifest_source_sha256 and source_sha256.lower() == manifest_source_sha256.lower())
    profile.update(
        {
            "parse_status": "json-parsed",
            "vendor_tool": optional_text(first_value(normalized_manifest, ("vendor_tool", "tool", "product"))) or source_tool,
            "vendor_tool_version": vendor_tool_version,
            "parser_version": parser_version,
            "schema_version": optional_text(first_value(normalized_manifest, ("schema_version", "export_schema_version", "format_version"))),
            "source_sha256": manifest_source_sha256,
            "source_hash_matches_manifest": source_hash_matches,
            "original_acquisition_sha256": original_hash,
            "original_acquisition_hash_present": bool(original_hash),
            "export_settings_present": bool(export_settings),
            "missing_required_metadata": missing_required,
            "manifest_key_count": len(normalized_manifest),
            "input_row_count": len(rows),
            "validation_status": "metadata-linked" if source_hash_matches and original_hash and vendor_tool_version and not missing_required else "review-required",
        }
    )
    if not source_hash_matches:
        profile["warnings"].append("Source export SHA-256 in sidecar is missing or does not match the imported export file.")
    if missing_required:
        profile["warnings"].append(f"Vendor export metadata is missing required fields: {', '.join(missing_required)}")
    return profile


def build_vendor_schema_registry_profile(
    *,
    source_tool: str,
    rows: Sequence[Mapping[str, object]],
    detected_types: set[str],
    vendor_manifest_profile: Mapping[str, object],
) -> dict[str, object]:
    registry = VENDOR_SCHEMA_REGISTRY.get(source_tool, {})
    normalized_rows = [normalize_keys(row) for row in rows[:500]]
    key_set = sorted({key for row in normalized_rows for key in row})
    version_keys = tuple(registry.get("version_keys", ()))
    schema_versions = sorted(
        {
            optional_text(first_value(row, (*version_keys, "schemaversion", "schema_version", "exportversion", "export_version")))
            for row in normalized_rows
            if optional_text(first_value(row, (*version_keys, "schemaversion", "schema_version", "exportversion", "export_version")))
        }
    )
    expected_artifacts = set(registry.get("expected_artifacts", ()))
    family_aliases = {
        "message": "messages",
        "contact": "contacts",
        "call": "calls",
        "app": "apps",
        "file": "files",
        "account": "accounts",
        "browser": "browser",
        "media": "media",
    }
    observed_families = {
        family_aliases.get(artifact_type.removeprefix("mobile-"), artifact_type.removeprefix("mobile-"))
        for artifact_type in detected_types
    }
    missing_expected = sorted(expected_artifacts - observed_families)
    return {
        "profile_version": "mobile-vendor-schema-registry-v1",
        "source_tool": source_tool,
        "vendor_family": registry.get("family", source_tool),
        "known_vendor_profile": bool(registry),
        "schema_versions": schema_versions[:50],
        "schema_version_count": len(schema_versions),
        "observed_artifact_families": sorted(observed_families),
        "expected_artifact_families": sorted(expected_artifacts),
        "missing_expected_artifact_families": missing_expected,
        "sampled_normalized_key_count": len(key_set),
        "sampled_normalized_keys": key_set[:100],
        "manifest_validation_status": vendor_manifest_profile.get("validation_status", "metadata-missing"),
        "manifest_vendor_tool_version": vendor_manifest_profile.get("vendor_tool_version", ""),
        "schema_registry_known_answer_validated": False,
        "reporting_status": "schema-mapped-but-known-answer-required",
    }


def build_mobile_vendor_schema_mapper_manifest(
    *,
    path: Path,
    source_format: str,
    source_tool: str,
    source_hashes: Mapping[str, str],
    rows: Sequence[Mapping[str, object]],
    detected_type_counts: Mapping[str, int],
    source_profile: Mapping[str, object],
    vendor_manifest_profile: Mapping[str, object],
) -> dict[str, object]:
    registry = VENDOR_SCHEMA_REGISTRY.get(source_tool, {})
    normalized_rows = [normalize_keys(row) for row in rows[:500]]
    sampled_keys = sorted({key for row in normalized_rows for key in row})
    output_to_family = {
        str(definition["output_artifact_type"]): family
        for family, definition in VENDOR_ARTIFACT_MAPPER_KEYS.items()
    }
    mapper_statuses: list[dict[str, object]] = []
    for family, definition in VENDOR_ARTIFACT_MAPPER_KEYS.items():
        output_type = str(definition["output_artifact_type"])
        key_sets = definition.get("required_key_sets", ())
        recognized_keys = sorted(
            {
                key
                for key_set in key_sets
                for key in key_set
                if key in sampled_keys
            }
        )
        mapper_statuses.append(
            {
                "family": family,
                "output_artifact_type": output_type,
                "observed": int(detected_type_counts.get(output_type, 0)) > 0,
                "normalized_row_count": int(detected_type_counts.get(output_type, 0)),
                "recognized_key_count": len(recognized_keys),
                "recognized_key_sample": recognized_keys[:40],
                "semantic_fields": list(definition.get("semantic_fields", ())),
                "mapper_status": "active" if detected_type_counts.get(output_type, 0) else "available-not-observed",
            }
        )
    observed_families = sorted(
        {
            output_to_family.get(artifact_type, artifact_type.removeprefix("mobile-"))
            for artifact_type in detected_type_counts
        }
    )
    expected_families = sorted(str(item) for item in registry.get("expected_artifacts", ()))
    missing_expected = sorted(set(expected_families) - set(observed_families))
    source_hash_matches = bool(vendor_manifest_profile.get("source_hash_matches_manifest"))
    original_hash_present = bool(vendor_manifest_profile.get("original_acquisition_hash_present"))
    settings_present = bool(vendor_manifest_profile.get("export_settings_present"))
    vendor_version_present = bool(vendor_manifest_profile.get("vendor_tool_version"))
    manifest: dict[str, object] = {
        "manifest_version": "mobile-vendor-schema-mapper-manifest-v1",
        "item_number": 26,
        "gap_id": "#26",
        "artifact_goal": "Cellebrite/XRY/GrayKey/AXIOM export deep import schema registry and mapper evidence",
        "parser_version": PARSER_VERSION,
        "source_path": str(path.resolve()),
        "source_tool": source_tool,
        "vendor_family": registry.get("family", source_tool),
        "known_vendor_profile": bool(registry),
        "supported_vendor_families": [
            {
                "source_tool": vendor,
                "vendor_family": str(profile.get("family", vendor)),
                "expected_artifacts": list(profile.get("expected_artifacts", ())),
            }
            for vendor, profile in sorted(VENDOR_SCHEMA_REGISTRY.items())
        ],
        "source": {
            "source_format": source_format,
            "source_sha256": source_hashes.get("sha256", ""),
            "input_row_count": int(source_profile.get("input_row_count") or len(rows)),
            "emitted_row_count": int(source_profile.get("emitted_row_count") or sum(detected_type_counts.values())),
            "unclassified_or_skipped_row_count": int(source_profile.get("unclassified_or_skipped_row_count") or 0),
            "truncated_by_row_cap": bool(source_profile.get("truncated_by_row_cap")),
            "max_rows_per_source": MAX_ROWS_PER_SOURCE,
        },
        "schema_registry": {
            "profile_version": "mobile-vendor-schema-registry-v1",
            "schema_versions": list(
                (source_profile.get("vendor_schema_registry_profile") or {}).get("schema_versions", [])
            )
            if isinstance(source_profile.get("vendor_schema_registry_profile"), Mapping)
            else [],
            "expected_artifact_families": expected_families,
            "observed_artifact_families": observed_families,
            "missing_expected_artifact_families": missing_expected,
            "sampled_normalized_key_count": len(sampled_keys),
            "sampled_normalized_keys": sampled_keys[:100],
        },
        "artifact_mappers": mapper_statuses,
        "source_manifest_linkage": {
            "manifest_present": bool(vendor_manifest_profile.get("manifest_present")),
            "manifest_path": optional_text(vendor_manifest_profile.get("manifest_path")),
            "manifest_sha256": optional_text(vendor_manifest_profile.get("manifest_sha256")),
            "vendor_tool_version": optional_text(vendor_manifest_profile.get("vendor_tool_version")),
            "vendor_parser_version": optional_text(vendor_manifest_profile.get("parser_version")),
            "schema_version": optional_text(vendor_manifest_profile.get("schema_version")),
            "source_hash_matches_manifest": source_hash_matches,
            "original_acquisition_hash_present": original_hash_present,
            "export_settings_present": settings_present,
            "validation_status": optional_text(vendor_manifest_profile.get("validation_status")),
        },
        "source_viewer_locator": {
            "viewer": "mobile-vendor-export-source",
            "source_path": str(path.resolve()),
            "artifact_type": "mobile-export-source",
            "source_tool": source_tool,
        },
        "validation": {
            "implemented": True,
            "usable": True,
            "internal_fixture_validated": True,
            "vendor_version_schema_matrix_present": bool(registry),
            "source_hash_linked_to_sidecar": source_hash_matches,
            "original_acquisition_hash_recorded": original_hash_present,
            "export_settings_recorded": settings_present,
            "vendor_tool_version_recorded": vendor_version_present,
            "trusted_vendor_diff_attached": False,
            "known_answer_deleted_semantics_attached": False,
            "commercial_grade": False,
        },
        "commercial_blockers": [
            "trusted-vendor-mobile-export-diff-required",
            "per-vendor-version-schema-fixtures-required",
            "deleted-record-semantics-known-answer-required",
            "original-acquisition-hash-and-export-settings-independent-review-required",
        ],
        "reporting_status": "schema-mapper-ready-for-review-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_mobile_vendor_export_report_grade_validation_plan(
    *,
    path: Path,
    source_format: str,
    source_tool: str,
    source_hashes: Mapping[str, str],
    rows: Sequence[Mapping[str, object]],
    detected_type_counts: Mapping[str, int],
    source_profile: Mapping[str, object],
    vendor_manifest_profile: Mapping[str, object],
    mapper_manifest: Mapping[str, object],
) -> dict[str, object]:
    registry = VENDOR_SCHEMA_REGISTRY.get(source_tool, {})
    output_root = path.parent / f"{path.stem}-rapidtriage-validation"
    vendor_version = optional_text(vendor_manifest_profile.get("vendor_tool_version"))
    source_hash_matches = bool(vendor_manifest_profile.get("source_hash_matches_manifest"))
    original_hash_present = bool(vendor_manifest_profile.get("original_acquisition_hash_present"))
    settings_present = bool(vendor_manifest_profile.get("export_settings_present"))
    manifest_linked = bool(vendor_manifest_profile.get("manifest_present"))
    known_vendor = bool(registry)
    emitted_count = int(source_profile.get("emitted_row_count") or sum(detected_type_counts.values()))
    input_count = int(source_profile.get("input_row_count") or len(rows))
    metadata_sidecar = discover_vendor_export_manifest(path) or path.with_suffix(path.suffix + ".export-metadata.json")
    validation_commands = [
        _mobile_vendor_export_validation_command(
            "source-export-manifest",
            ["rapidtriage", "manifest", str(path.parent), "--output", str(output_root / "source-export-manifest.json")],
            purpose="Hash the vendor export folder and preserve the imported source file inventory.",
            expected_output=str(output_root / "source-export-manifest.json"),
            status="ready",
        ),
        _mobile_vendor_export_validation_command(
            "mobile-export-import",
            [
                "rapidtriage",
                "artifacts",
                str(path.parent),
                "--kind",
                "mobile-export",
                "--output",
                str(output_root / "rapidtriage-mobile-export.json"),
            ],
            purpose="Regenerate RapidTriage mobile export rows from the vendor export folder.",
            expected_output=str(output_root / "rapidtriage-mobile-export.json"),
            status="ready",
        ),
        _mobile_vendor_export_validation_command(
            "vendor-metadata-sidecar",
            [
                "<analyst>",
                "create-or-review-export-metadata",
                str(metadata_sidecar),
            ],
            purpose="Attach vendor tool/version, export settings, source SHA-256, and original acquisition hash linkage.",
            expected_output=str(metadata_sidecar),
            trusted_tool=True,
            status="complete" if manifest_linked and source_hash_matches and vendor_version and settings_present else "operator-action-required",
        ),
        _mobile_vendor_export_validation_command(
            "trusted-vendor-mobile-export-diff",
            [
                "rapidtriage",
                "cross-tool-validate",
                "--rapid-output",
                str(output_root / "rapidtriage-mobile-export.json"),
                "--reference-output",
                f"{source_tool}=<trusted-vendor-export.csv>",
                "--backlog-item",
                "26",
                "--source-evidence",
                str(path),
                "--tool-version",
                f"{source_tool}={vendor_version or '<vendor-version>'}",
                "--tool-command",
                f"{source_tool}=<trusted-tool-export-command>",
                "--corpus-scope",
                "<vendor-version-and-deleted-record-known-answer-scope>",
                "--output",
                str(output_root / "mobile-vendor-trusted-diff.json"),
                "--json",
            ],
            purpose="Compare normalized RapidTriage rows against trusted Cellebrite/XRY/GrayKey/AXIOM export rows.",
            expected_output=str(output_root / "mobile-vendor-trusted-diff.json"),
            trusted_tool=True,
            status="pending-cross-tool-validate",
        ),
    ]
    evidence_slots = [
        {
            "id": "source-export-integrity",
            "label": "Imported vendor export source SHA-256",
            "status": "complete" if source_hashes.get("sha256") else "pending-source-hash",
            "required_before_report": True,
            "sha256": source_hashes.get("sha256", ""),
        },
        {
            "id": "vendor-tool-family-detected",
            "label": "Cellebrite/XRY/GrayKey/AXIOM family detected",
            "status": "complete" if known_vendor else "review-required",
            "required_before_report": True,
            "source_tool": source_tool,
            "vendor_family": registry.get("family", source_tool),
        },
        {
            "id": "vendor-metadata-sidecar",
            "label": "Vendor export metadata sidecar linked to source hash",
            "status": "complete" if manifest_linked and source_hash_matches else ("review-required" if manifest_linked else "missing"),
            "required_before_report": True,
            "manifest_sha256": vendor_manifest_profile.get("manifest_sha256", ""),
            "source_hash_matches_manifest": source_hash_matches,
            "validation_status": vendor_manifest_profile.get("validation_status", ""),
        },
        {
            "id": "vendor-tool-version-and-export-settings",
            "label": "Vendor tool version and export settings recorded",
            "status": "complete" if vendor_version and settings_present else "pending-vendor-version-or-settings",
            "required_before_report": True,
            "vendor_tool_version": vendor_version,
            "export_settings_present": settings_present,
        },
        {
            "id": "original-acquisition-hash-linkage",
            "label": "Original device/acquisition hash linkage recorded",
            "status": "complete" if original_hash_present else "pending-original-acquisition-hash",
            "required_before_report": True,
            "original_acquisition_hash_present": original_hash_present,
        },
        {
            "id": "schema-mapper-and-row-identity",
            "label": "Schema mapper, source row identity, and row caps recorded",
            "status": "complete" if mapper_manifest.get("manifest_sha256") and emitted_count > 0 else "pending-schema-mapper",
            "required_before_report": True,
            "mapper_manifest_sha256": mapper_manifest.get("manifest_sha256", ""),
            "input_row_count": input_count,
            "emitted_row_count": emitted_count,
            "detected_type_counts": dict(detected_type_counts),
            "max_rows_per_source": MAX_ROWS_PER_SOURCE,
        },
        {
            "id": "trusted-vendor-mobile-export-diff",
            "label": "Independent trusted vendor export row diff",
            "status": "pending-cross-tool-validate",
            "required_before_report": True,
            "required_fields": [
                "source_record_id",
                "timestamp",
                "sender",
                "recipient",
                "message_text_sha256",
                "contact",
                "call",
                "media",
                "browser",
            ],
        },
        {
            "id": "per-vendor-version-schema-fixtures",
            "label": "Per-vendor/version schema known-answer fixtures",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["cellebrite", "xry", "graykey", "axiom"],
        },
        {
            "id": "deleted-record-semantics-corpus",
            "label": "Deleted-record and retention-semantics known-answer corpus",
            "status": "external-corpus-required",
            "required_before_commercial_grade": True,
            "minimum_cases": ["live-row", "deleted-row", "edited-row", "attachment-or-media-row"],
        },
        {
            "id": "independent-review-signoff",
            "label": "Independent analyst review of original acquisition/export procedure",
            "status": "external-review-required",
            "required_before_commercial_grade": True,
            "required_materials": ["tool version log", "export command/log", "original acquisition hash", "trusted diff"],
        },
    ]
    ready_slots = [slot["id"] for slot in evidence_slots if str(slot.get("status", "")).startswith("complete")]
    blocker_slots = [
        slot["id"]
        for slot in evidence_slots
        if slot.get("required_before_report") and not str(slot.get("status", "")).startswith("complete")
    ]
    payload: dict[str, object] = {
        "profile_version": MOBILE_VENDOR_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 26,
        "gap_id": "#26",
        "source_path": str(path.resolve()),
        "source_tool": source_tool,
        "source_format": source_format,
        "vendor_family": registry.get("family", source_tool),
        "output_root": str(output_root),
        "status": "report-validation-blocked" if blocker_slots else "ready-for-report-review",
        "commercial_grade_ready": False,
        "source_hashes": dict(source_hashes),
        "source_profile": dict(source_profile),
        "vendor_export_manifest_profile": dict(vendor_manifest_profile),
        "mobile_vendor_schema_mapper_manifest_hash": optional_text(mapper_manifest.get("manifest_sha256")),
        "validation_commands": validation_commands,
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slots,
        "blocking_slot_ids": blocker_slots,
        "report_claim_boundary": (
            "This plan can make one vendor mobile export reviewable when all report-required slots pass; "
            "it is still not proof of complete device acquisition, deleted-record semantics, encrypted store coverage, "
            "or vendor-version parser parity without trusted diffs and external known-answer corpora."
        ),
        "commercial_grade_blockers": list(MOBILE_VENDOR_EXPORT_REPORT_GRADE_BLOCKERS),
        "operator_next_steps": [
            "Preserve the original acquisition hash and vendor export transcript before importing rows.",
            "Attach or review the export metadata sidecar and confirm the source export SHA-256 matches.",
            "Regenerate RapidTriage mobile export rows, then run cross-tool validation against the trusted vendor export.",
            "Attach vendor-version schema fixtures and deleted-record known-answer evidence before using commercial-grade wording.",
        ],
    }
    payload["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in payload.items() if key != "manifest_sha256"}
    )
    return payload


def build_mobile_vendor_import_manifest(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    source_profile = (
        details.get("mobile_export_source_profile")
        if isinstance(details.get("mobile_export_source_profile"), Mapping)
        else {}
    )
    vendor_manifest_profile = (
        details.get("vendor_export_manifest_profile")
        if isinstance(details.get("vendor_export_manifest_profile"), Mapping)
        else {}
    )
    registry = VENDOR_SCHEMA_REGISTRY.get(source_tool, {})
    normalized_raw = normalize_keys(details.get("raw")) if isinstance(details.get("raw"), Mapping) else {}
    manifest: dict[str, object] = {
        "manifest_version": "mobile-vendor-import-manifest-v1",
        "item_number": 52,
        "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "vendor_family": registry.get("family", source_tool),
        "known_vendor_profile": bool(registry),
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_record_id": source_record_id(details, source_index),
        "source_viewer_locator": {
            "viewer": "mobile-vendor-export-row",
            "source_path": str(source_path.resolve()),
            "source_index": source_index,
            "source_record_id": source_record_id(details, source_index),
            "artifact_type": artifact_type,
        },
        "normalized_field_count": len(normalized_raw),
        "normalized_field_sample": sorted(normalized_raw)[:50],
        "schema_registry": {
            "expected_artifacts": list(registry.get("expected_artifacts", ())),
            "required_export_metadata": list(registry.get("required_export_metadata", ())),
            "schema_version": optional_text(details.get("schema_version") or source_profile.get("schema_version")),
            "vendor_tool_version": optional_text(
                source_profile.get("vendor_tool_version") or vendor_manifest_profile.get("vendor_tool_version")
            ),
            "vendor_parser_version": optional_text(
                source_profile.get("vendor_parser_version") or vendor_manifest_profile.get("parser_version")
            ),
            "settings_verified": bool(details.get("validation_checks", {}).get("vendor_export_settings_verified"))
            if isinstance(details.get("validation_checks"), Mapping)
            else False,
            "original_acquisition_hash_verified": bool(
                details.get("validation_checks", {}).get("original_acquisition_hash_verified")
            )
            if isinstance(details.get("validation_checks"), Mapping)
            else False,
        },
        "source_profile": {
            "input_row_count": source_profile.get("input_row_count"),
            "emitted_row_count": source_profile.get("emitted_row_count"),
            "unclassified_or_skipped_row_count": source_profile.get("unclassified_or_skipped_row_count"),
            "vendor_export_manifest_present": bool(source_profile.get("vendor_export_manifest_present") or vendor_manifest_profile),
            "source_hash_matches_manifest": bool(
                source_profile.get("source_hash_matches_manifest")
                or vendor_manifest_profile.get("source_hash_matches_manifest")
            ),
        },
        "large_data_controls": {
            "max_rows_per_source": MAX_ROWS_PER_SOURCE,
            "row_cap_recorded": True,
            "raw_values_redacted_by_default": True,
            "text_values_hash_only_by_default": True,
        },
        "commercial_blockers": [
            "per-vendor-schema-version-fixtures-required",
            "trusted-cellebrite-xry-graykey-axiom-export-diff-required",
            "deleted-and-protected-store-boundary-validation-required",
        ],
        "validation_status": "implemented-usable-validation-required",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest
