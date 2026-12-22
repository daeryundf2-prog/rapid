"""Amcache string clusters, schema profiles, and row manifests."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .constants import (
    AMCACHE_ROW_CLUSTER_WINDOW_BYTES,
    EXECUTION_DIFF_COMPARE_FIELDS,
    EXECUTION_NATIVE_CAPABILITIES,
    MAX_NATIVE_AMCACHE_SCAN_BYTES,
    PARSER_VERSION,
    QC_PREP_EXECUTION_ITEM_NUMBERS,
)
from .string_scan import occurrence_window_lookup
from .validation import (
    execution_artifact_validation_profile,
    execution_diff_required_fields,
    execution_reportability_decision,
)
from .values import (
    display_name_for_execution_key,
    execution_file_name,
    looks_like_executable_path,
    normalize_execution_path,
    parse_timestamp_value,
    stable_execution_json_sha256,
    unique_preserve_order,
)


def amcache_entry_evidence(
    *,
    source_format: str,
    source_key: str,
    executable_path: str,
    execution_fields: Mapping[str, object],
    timestamp: str,
    timestamp_source: str,
    decoded_values: Mapping[str, str],
    sha1_candidates: list[str] | None = None,
) -> dict[str, object]:
    sha1 = str(execution_fields.get("sha1") or "")
    candidate_hashes = sorted(set([sha1, *list(sha1_candidates or [])]) - {""})
    metadata_fields = [
        field
        for field in ("program_name", "publisher", "file_description", "product_name")
        if str(execution_fields.get(field) or "")
    ]
    return {
        "source_format": source_format,
        "source_key": source_key,
        "normalized_path": normalize_execution_path(executable_path),
        "file_name": execution_file_name(executable_path),
        "path_present": bool(executable_path),
        "sha1": sha1,
        "sha1_candidates": candidate_hashes,
        "hash_present": bool(candidate_hashes),
        "metadata_fields_present": metadata_fields,
        "metadata_field_count": len(metadata_fields),
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": amcache_timestamp_semantics(timestamp_source, source_format),
        "source_value_names": sorted(str(key) for key in decoded_values),
        "source_value_count": len(decoded_values),
        "execution_caveat": "Amcache supports program presence/install/execution-related pivots but is not standalone proof of execution.",
        "report_grade_ready": False,
        "validation_required": True,
    }


def amcache_schema_profile(
    *,
    source_format: str,
    timestamp_source: str,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    executable_path: str,
    sha1: str,
) -> dict[str, object]:
    reportability_decision = execution_reportability_decision(
        artifact_type="amcache-entry",
        artifact_scope="amcache-reg-export" if source_format == "reg" else "amcache-native-hive",
        report_grade=report_grade,
        validation_checks=validation_checks,
    )
    return {
        "profile_version": "amcache-schema-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "readiness_item_number": 15,
        "qc_prep_item_number": QC_PREP_EXECUTION_ITEM_NUMBERS["amcache-entry"],
        "qc_prep_item_goal": "Deepen Amcache schema/version decoding and timestamp semantics.",
        "commercial_gap_id": "#7",
        "artifact_family": "amcache",
        "source_format": source_format,
        "current_decode_level": "reg-export-mapping" if source_format == "reg" else "native-string-pivot-only",
        "qc_prep_contract": {
            "implemented": [
                "reg-export Amcache row mapping",
                "native Amcache.hve bounded path/hash string pivots",
                "path, SHA1, publisher, product, description, and timestamp-source normalization",
                "row citation manifest and reportability decision",
            ],
            "usable_outputs": ["amcache-entry", "amcache-hive"],
            "validated_by_current_tests": [
                "trusted AmcacheParser-style row diff helper",
                "metadata mismatch blocking",
                "timestamp-source and not-standalone-execution wording",
            ],
            "not_report_grade_until": [
                "native Amcache schema row decoder is implemented by Windows build",
                "timestamp semantics are validated with known-answer fixtures",
                "trusted parser diffs are attached for the case evidence",
            ],
        },
        "schema_components": {
            "inventory_application_file": True,
            "inventory_application": True,
            "root_file_paths": bool(executable_path),
            "sha1_candidates": bool(sha1 or validation_checks.get("has_hash_candidates")),
            "native_schema_row_decode": bool(EXECUTION_NATIVE_CAPABILITIES["native_amcache_schema_decode"]),
            "timestamp_semantics_validated": timestamp_source not in {"", "not_available_native_string_pivot"}
            and not bool(validation_checks.get("requires_second_parser_validation")),
        },
        "timestamp_semantics": amcache_timestamp_semantics(timestamp_source, source_format),
        "reportability_decision": reportability_decision,
        "evidence_fields": {
            "executable_path": executable_path,
            "sha1": sha1,
            "timestamp_source": timestamp_source,
        },
        "execution_artifact_validation_profile": execution_artifact_validation_profile(
            artifact_family="amcache",
            validation_checks=validation_checks,
            report_grade=report_grade,
            evidence_fields={
                "executable_path": executable_path,
                "sha1": sha1,
                "timestamp_source": timestamp_source,
            },
        ),
        "required_independent_checks": [
            "validate Amcache.hve schema map by Windows build",
            "decode row-level timestamps and distinguish install/presence/execution-related semantics",
            "cross-check hash/path with MFT, Prefetch, BAM/DAM, UserAssist, and event logs",
            "run known-answer fixtures for AmcacheParser/RECmd parity",
        ],
        "standalone_execution_proof": False,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": list(report_grade.get("blockers") or []),
    }


def amcache_hive_evidence(
    path_candidates: list[str],
    sha1_candidates: list[str],
    strings: list[str],
    clusters: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:
    cluster_rows = list(clusters or [])
    return {
        "candidate_path_count": len(path_candidates),
        "candidate_sha1_count": len(sha1_candidates),
        "candidate_row_cluster_count": len(cluster_rows),
        "clustered_path_count": sum(1 for cluster in cluster_rows if cluster.get("executable_path")),
        "clustered_hash_count": sum(1 for cluster in cluster_rows if cluster.get("sha1_candidates")),
        "clustered_timestamp_candidate_count": sum(1 for cluster in cluster_rows if cluster.get("timestamp_candidates")),
        "candidate_program_names": sorted({display_name_for_execution_key(path) for path in path_candidates if path})[:100],
        "schema_decode_status": "not-implemented-string-pivot-only",
        "row_cluster_status": "bounded-nearby-string-clusters" if cluster_rows else "not-available",
        "row_cluster_window_bytes": AMCACHE_ROW_CLUSTER_WINDOW_BYTES,
        "string_sample_count": min(len(strings), 25),
        "report_grade_ready": False,
        "validation_required": True,
        "commercial_grade_blockers": ["native-amcache-schema-decoding-required", "row-level-timestamp-extraction-required"],
    }


def amcache_row_cluster_evidence(cluster: Mapping[str, object]) -> dict[str, object]:
    if not cluster:
        return {
            "cluster_status": "not-available",
            "validation_required": True,
            "report_grade_ready": False,
        }
    return {
        "cluster_status": "bounded-nearby-string-cluster",
        "source_offset": int(cluster.get("source_offset") or 0),
        "source_encoding": str(cluster.get("source_encoding") or ""),
        "cluster_window_bytes": AMCACHE_ROW_CLUSTER_WINDOW_BYTES,
        "nearby_string_count": int(cluster.get("nearby_string_count") or 0),
        "nearby_offsets": [int(value) for value in cluster.get("nearby_offsets", []) if str(value).isdigit()][:25]
        if isinstance(cluster.get("nearby_offsets"), list)
        else [],
        "sha1_candidates": [str(value) for value in cluster.get("sha1_candidates", [])][:25]
        if isinstance(cluster.get("sha1_candidates"), list)
        else [],
        "timestamp_candidates": [str(value) for value in cluster.get("timestamp_candidates", [])][:25]
        if isinstance(cluster.get("timestamp_candidates"), list)
        else [],
        "metadata_candidates": [str(value) for value in cluster.get("metadata_candidates", [])][:25]
        if isinstance(cluster.get("metadata_candidates"), list)
        else [],
        "schema_decode_status": "not-implemented-cluster-only",
        "row_level_timestamp_status": (
            "nearby-string-timestamp-candidate" if cluster.get("timestamp_candidates") else "not-row-decoded"
        ),
        "validation_required": True,
        "report_grade_ready": False,
        "reportability_warning": (
            "Nearby Amcache strings preserve review pivots, not decoded InventoryApplicationFile row semantics. "
            "Validate with AmcacheParser/RECmd before report-grade use."
        ),
    }


def amcache_report_citation_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_key: str,
    source_index: int,
    executable_path: str,
    sha1_candidates: Sequence[str],
    timestamp: str,
    timestamp_source: str,
    source_offset: int,
    row_cluster_evidence: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    normalized_path = normalize_execution_path(executable_path)
    row_identity = {
        "source_format": source_format,
        "source_key": source_key,
        "source_index": source_index,
        "executable_path": executable_path,
        "normalized_path": normalized_path,
        "file_name": execution_file_name(executable_path),
        "sha1_candidates": sorted({str(value).lower() for value in sha1_candidates if str(value)}),
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": amcache_timestamp_semantics(timestamp_source, source_format),
        "source_offset": source_offset,
    }
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "amcache-source",
            "ref_id": "amcache-source",
            "source_path": source_path,
            "source_sha256": source_hashes.get("sha256", ""),
            "source_format": source_format,
            "source_viewer_locator": {
                "viewer": "registry-export" if source_format == "reg" else "source-hex",
                "source_key": source_key,
                "source_offset": source_offset,
            },
        },
        {
            "kind": "amcache-program-identity",
            "ref_id": "amcache-program-identity",
            "normalized_path_sha256": stable_execution_json_sha256(normalized_path),
            "sha1_candidates": row_identity["sha1_candidates"],
            "file_name": row_identity["file_name"],
        },
        {
            "kind": "amcache-timestamp-semantics",
            "ref_id": "amcache-timestamp-semantics",
            "timestamp": timestamp,
            "timestamp_source": timestamp_source,
            "timestamp_semantics": row_identity["timestamp_semantics"],
            "standalone_execution_proof": False,
        },
    ]
    if row_cluster_evidence:
        citation_refs.append(
            {
                "kind": "amcache-row-cluster",
                "ref_id": "amcache-row-cluster",
                "cluster_status": row_cluster_evidence.get("cluster_status", ""),
                "source_offset": row_cluster_evidence.get("source_offset", source_offset),
                "cluster_window_bytes": row_cluster_evidence.get("cluster_window_bytes", 0),
                "nearby_string_count": row_cluster_evidence.get("nearby_string_count", 0),
                "nearby_offsets": list(row_cluster_evidence.get("nearby_offsets") or [])[:25],
                "source_viewer_locator": {
                    "viewer": "source-hex",
                    "source_offset": row_cluster_evidence.get("source_offset", source_offset),
                    "length": row_cluster_evidence.get("cluster_window_bytes", AMCACHE_ROW_CLUSTER_WINDOW_BYTES),
                },
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "amcache-report-citation-manifest-v1",
        "parser_version": PARSER_VERSION,
        "artifact_type": "amcache-entry",
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "format": source_format,
        },
        "row_identity": row_identity,
        "row_identity_hash": stable_execution_json_sha256(row_identity),
        "citation_refs": citation_refs,
        "citation_ref_count": len(citation_refs),
        "validation_summary": {
            "report_grade_status": str(report_grade.get("status") or ""),
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or ["#7"]),
            "timestamp_semantics_validated": False,
            "native_schema_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_amcache_schema_decode"]),
        },
        "reportability": {
            "allowed_use": "program-presence-install-execution-related-pivot",
            "standalone_execution_proof": False,
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "blockers": list(report_grade.get("blockers") or []),
        },
    }
    manifest["manifest_sha256"] = stable_execution_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def amcache_schema_version_profile(
    *,
    source_format: str,
    source_key: str,
    executable_path: str,
    execution_fields: Mapping[str, object],
    timestamp_source: str,
    decoded_values: Mapping[str, str],
    row_cluster_evidence: Mapping[str, object],
) -> dict[str, object]:
    haystack = " ".join(
        [
            source_key,
            source_format,
            executable_path,
            " ".join(str(key) for key in decoded_values),
            " ".join(str(value) for value in decoded_values.values()),
            " ".join(str(value) for value in row_cluster_evidence.get("metadata_candidates") or []),
        ]
    ).lower()
    if "inventoryapplicationfile" in haystack:
        schema_family = "inventory-application-file"
        windows_generation_hint = "windows-10-11"
        expected_fields = ["path", "sha1", "publisher", "file_description", "product_name"]
    elif "inventoryapplication" in haystack:
        schema_family = "inventory-application"
        windows_generation_hint = "windows-10-11"
        expected_fields = ["program_name", "publisher"]
    elif "root\\file" in haystack or "\\file\\" in haystack:
        schema_family = "root-file"
        windows_generation_hint = "windows-8-8.1-early-10"
        expected_fields = ["path", "sha1"]
    elif source_format == "amcache-hive":
        schema_family = "native-string-pivot-unresolved"
        windows_generation_hint = "unknown-native-hive"
        expected_fields = ["path", "sha1", "schema_marker"]
    else:
        schema_family = "registry-export-unclassified"
        windows_generation_hint = "unknown-export"
        expected_fields = ["path", "sha1"]

    present_fields: set[str] = set()
    if executable_path:
        present_fields.add("path")
    if str(execution_fields.get("program_name") or ""):
        present_fields.add("program_name")
    if str(execution_fields.get("publisher") or ""):
        present_fields.add("publisher")
    if str(execution_fields.get("file_description") or ""):
        present_fields.add("file_description")
    if str(execution_fields.get("product_name") or ""):
        present_fields.add("product_name")
    if str(execution_fields.get("sha1") or "") or row_cluster_evidence.get("sha1_candidates"):
        present_fields.add("sha1")
    if "inventoryapplication" in haystack or "root\\file" in haystack or source_format == "amcache-hive":
        present_fields.add("schema_marker")
    if timestamp_source and timestamp_source != "not_available_native_string_pivot":
        present_fields.add("timestamp")

    missing_expected = [field for field in expected_fields if field not in present_fields]
    confidence = 0.35
    if schema_family not in {"registry-export-unclassified", "native-string-pivot-unresolved"}:
        confidence += 0.2
    confidence += min(0.3, len(present_fields) * 0.05)
    if row_cluster_evidence.get("cluster_status") == "bounded-nearby-string-cluster":
        confidence += 0.08

    return {
        "profile_version": "amcache-schema-version-profile-v1",
        "commercial_gap_id": "#7",
        "source_format": source_format,
        "source_key": source_key,
        "detected_schema_family": schema_family,
        "windows_generation_hint": windows_generation_hint,
        "decode_level": "registry-export-mapped" if source_format == "reg" else "native-string-pivot-only",
        "expected_fields": expected_fields,
        "present_fields": sorted(present_fields),
        "missing_expected_fields": missing_expected,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": amcache_timestamp_semantics(timestamp_source, source_format),
        "row_cluster_status": str(row_cluster_evidence.get("cluster_status") or "not-available"),
        "confidence": round(min(confidence, 0.9), 2),
        "validation_required": True,
        "schema_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_amcache_schema_decode"]),
        "commercial_grade_blockers": sorted(
            {
                "native-amcache-schema-decoding-required",
                "amcache-windows-version-schema-map-required",
                "amcache-timestamp-semantics-validation-required",
            }
        ),
    }


def amcache_row_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_key: str,
    source_index: int,
    executable_path: str,
    sha1_candidates: Sequence[str],
    timestamp: str,
    timestamp_source: str,
    source_offset: int,
    row_cluster_evidence: Mapping[str, object],
    schema_version_profile: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    required_fields = execution_diff_required_fields("amcache")
    row_identity = {
        "source_format": source_format,
        "source_key": source_key,
        "source_index": source_index,
        "source_offset": source_offset,
        "executable_path": executable_path,
        "normalized_path": normalize_execution_path(executable_path),
        "file_name": execution_file_name(executable_path),
        "sha1_candidates": sorted({str(value).lower() for value in sha1_candidates if str(value)}),
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": amcache_timestamp_semantics(timestamp_source, source_format),
    }
    row_manifest: dict[str, object] = {
        "manifest_version": "amcache-row-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_gap_id": "#7",
        "artifact_type": "amcache-entry",
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "format": source_format,
        },
        "row_identity": row_identity,
        "row_identity_hash": stable_execution_json_sha256(row_identity),
        "schema_version_profile": dict(schema_version_profile),
        "source_viewer_locator": {
            "viewer": "registry-export" if source_format == "reg" else "source-hex",
            "source_key": source_key,
            "source_offset": source_offset,
            "length": row_cluster_evidence.get("cluster_window_bytes", AMCACHE_ROW_CLUSTER_WINDOW_BYTES)
            if row_cluster_evidence
            else 0,
        },
        "trusted_diff_contract": {
            "profile_version": "execution-artifact-trusted-diff-v1",
            "artifact_family": "amcache",
            "compare_fields": list(EXECUTION_DIFF_COMPARE_FIELDS),
            "required_fields": required_fields,
        },
        "validation_summary": {
            "report_grade_status": str(report_grade.get("status") or ""),
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or ["#7"]),
            "native_schema_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_amcache_schema_decode"]),
            "trusted_parser_diff_required": True,
            "timestamp_semantics_validated": False,
            "row_cluster_status": str(row_cluster_evidence.get("cluster_status") or "not-available"),
        },
        "reportability": {
            "allowed_use": "program-presence-install-execution-related-pivot",
            "standalone_execution_proof": False,
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "blockers": sorted(
                set(str(item) for item in report_grade.get("blockers") or [])
                | {
                    "amcache-timestamp-semantics-validation-required",
                    "amcache-trusted-parser-diff-required",
                }
            ),
        },
        "large_data_controls": {
            "bounded_native_string_scan_bytes": MAX_NATIVE_AMCACHE_SCAN_BYTES,
            "row_cluster_window_bytes": AMCACHE_ROW_CLUSTER_WINDOW_BYTES,
            "native_row_decode_required_for_commercial_claims": True,
        },
    }
    row_manifest["manifest_sha256"] = stable_execution_json_sha256(
        {key: value for key, value in row_manifest.items() if key != "manifest_sha256"}
    )
    return row_manifest


def amcache_timestamp_semantics(timestamp_source: str, source_format: str) -> str:
    if not timestamp_source:
        return "not-available"
    if source_format == "amcache-hive":
        return "native-string-pivot-does-not-prove-row-timestamp"
    lowered = timestamp_source.lower()
    if "key" in lowered:
        return "registry-key-timestamp-candidate"
    if "value" in lowered or "timestamp" in lowered:
        return "exported-amcache-field-timestamp-candidate"
    return "timestamp-candidate-validation-required"


def collect_amcache_candidate_clusters(occurrences: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    nearby_occurrences = occurrence_window_lookup(occurrences, AMCACHE_ROW_CLUSTER_WINDOW_BYTES)
    path_occurrences = [
        item
        for item in occurrences
        if looks_like_executable_path(str(item.get("text") or ""))
    ]
    clusters: dict[str, dict[str, object]] = {}
    for item in path_occurrences:
        executable_path = str(item.get("text") or "")
        normalized_path = normalize_execution_path(executable_path)
        if not normalized_path:
            continue
        source_offset = int(item.get("offset") or 0)
        nearby = nearby_occurrences(source_offset)
        sha1_candidates = sorted(
            {
                match.group(0).lower()
                for candidate in nearby
                for match in re.finditer(r"(?i)\b[0-9a-f]{40}\b", str(candidate.get("text") or ""))
            }
        )
        timestamp_candidates = [
            value
            for _, value in sorted(
                {
                    (abs(int(candidate.get("offset") or 0) - source_offset), parsed)
                    for candidate in nearby
                    for parsed in [parse_timestamp_value(str(candidate.get("text") or ""))]
                    if parsed
                }
            )
        ]
        metadata_candidates = amcache_metadata_candidates(executable_path, nearby)
        existing = clusters.get(normalized_path)
        cluster = {
            "executable_path": executable_path,
            "normalized_path": normalized_path,
            "source_offset": source_offset,
            "source_encoding": str(item.get("encoding") or ""),
            "nearby_string_count": len(nearby),
            "nearby_offsets": sorted({int(candidate.get("offset") or 0) for candidate in nearby})[:100],
            "sha1_candidates": sha1_candidates,
            "timestamp_candidates": timestamp_candidates,
            "metadata_candidates": metadata_candidates,
            "parser_confidence": min(
                0.7,
                0.45
                + (0.08 if sha1_candidates else 0)
                + (0.06 if timestamp_candidates else 0)
                + (0.04 if metadata_candidates else 0),
            ),
        }
        if existing is None or len(nearby) > int(existing.get("nearby_string_count") or 0):
            clusters[normalized_path] = cluster
    return sorted(clusters.values(), key=lambda row: (int(row.get("source_offset") or 0), str(row.get("normalized_path") or "")))[:100]


def amcache_metadata_candidates(executable_path: str, nearby: Sequence[Mapping[str, object]]) -> list[str]:
    blocked = {normalize_execution_path(executable_path)}
    values: list[str] = []
    for candidate in nearby:
        text = " ".join(str(candidate.get("text") or "").split()).strip()
        if not text or normalize_execution_path(text) in blocked:
            continue
        if looks_like_executable_path(text):
            continue
        if re.fullmatch(r"(?i)[0-9a-f]{40}", text):
            continue
        if parse_timestamp_value(text):
            continue
        if 3 <= len(text) <= 160:
            values.append(text)
    return list(unique_preserve_order(values))[:25]
