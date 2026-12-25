"""Vendor export manifest, schema registry and mapper profiles, and their validation plan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.evidence_json import evidence_json
from ....core.hash_cache import read_hashed_bytes
from ..._shared import JSON_READ_ERRORS, optional_text
from ..constants import (
    MAX_ROWS_PER_SOURCE,
    VENDOR_SCHEMA_REGISTRY,
)
from ..helpers import (
    discover_vendor_export_manifest,
    first_value,
    normalize_keys,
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
            manifest = evidence_json(manifest_bytes.decode("utf-8"))
        except UnicodeDecodeError:
            # WHY: Keep the digest of the original sidecar bytes when decoding a non-UTF-8 export for display.
            manifest = evidence_json(manifest_bytes.decode("utf-8", errors="replace"))
            profile["warnings"] = ["Vendor export metadata sidecar was not valid UTF-8; decoded with replacement characters."]
    except JSON_READ_ERRORS as exc:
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


def build_mobile_export_source_profile(
    *,
    path: Path,
    source_format: str,
    source_tool: str,
    rows: Sequence[Mapping[str, object]],
    emitted: int,
    detected_types: set[str],
    vendor_manifest_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    key_counts: dict[str, int] = {}
    for row in rows[: min(len(rows), 500)]:
        for key in normalize_keys(row):
            key_counts[key] = key_counts.get(key, 0) + 1
    common_keys = [
        {"key": key, "observed_in_sample_rows": count}
        for key, count in sorted(key_counts.items(), key=lambda item: (-item[1], item[0]))[:50]
    ]
    input_rows = len(rows)
    unclassified = max(input_rows - emitted, 0)
    warnings: list[str] = []
    if unclassified:
        warnings.append(f"{unclassified} input rows were not classified into supported mobile artifact types.")
    if input_rows > MAX_ROWS_PER_SOURCE:
        warnings.append(f"Input has {input_rows} rows; per-source processing is capped at {MAX_ROWS_PER_SOURCE} emitted artifacts.")
    if source_tool == "mobile-export":
        warnings.append("Vendor tool family was inferred as generic mobile-export; attach export metadata before reporting.")
    manifest_profile = dict(vendor_manifest_profile or {})
    schema_registry_profile = build_vendor_schema_registry_profile(
        source_tool=source_tool,
        rows=rows,
        detected_types=detected_types,
        vendor_manifest_profile=manifest_profile,
    )
    return {
        "profile_version": "mobile-export-source-schema-v1",
        "source_path": str(path.resolve()),
        "source_tool": source_tool,
        "source_format": source_format,
        "input_row_count": input_rows,
        "emitted_row_count": emitted,
        "unclassified_or_skipped_row_count": unclassified,
        "detected_artifact_types": sorted(detected_types),
        "detected_artifact_type_count": len(detected_types),
        "sampled_key_count": len(key_counts),
        "common_keys": common_keys,
        "max_rows_per_source": MAX_ROWS_PER_SOURCE,
        "truncated_by_row_cap": input_rows > MAX_ROWS_PER_SOURCE,
        "schema_registry_status": "candidate-needs-vendor-version-map",
        "vendor_schema_registry_profile": schema_registry_profile,
        "vendor_export_manifest_profile": manifest_profile,
        "vendor_export_manifest_present": bool(manifest_profile.get("manifest_present")),
        "vendor_tool_version": optional_text(manifest_profile.get("vendor_tool_version")),
        "vendor_parser_version": optional_text(manifest_profile.get("parser_version")),
        "original_acquisition_hash_verified": bool(manifest_profile.get("original_acquisition_hash_present")),
        "source_hash_matches_manifest": bool(manifest_profile.get("source_hash_matches_manifest")),
        "vendor_tool_hint_present": source_tool in {"cellebrite", "xry", "graykey", "axiom"},
        "warnings": warnings,
        "reporting_status": "triage-import-not-commercial-schema-validation",
    }
