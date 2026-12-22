"""BAM/DAM string clusters, decode profile, and row manifests."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .constants import (
    BAM_DAM_ROW_CLUSTER_WINDOW_BYTES,
    EXECUTION_DIFF_COMPARE_FIELDS,
    EXECUTION_NATIVE_CAPABILITIES,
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
    execution_file_name,
    looks_like_executable_path,
    normalize_execution_path,
    parse_timestamp_value,
    stable_execution_json_sha256,
    unique_preserve_order,
)


def bam_dam_entry_evidence(
    *,
    key: str,
    executable_path: str,
    user_sid: str,
    timestamp: str,
    timestamp_source: str,
    decoded_values: Mapping[str, str],
    source_format: str = "reg",
    source_offset: int | None = None,
    nearby_metadata_candidates: Sequence[str] | None = None,
) -> dict[str, object]:
    return {
        "source_key": key,
        "source_format": source_format,
        "source_offset": source_offset,
        "normalized_path": normalize_execution_path(executable_path),
        "file_name": execution_file_name(executable_path),
        "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
        "user_sid": user_sid,
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": "bam-dam-last-execution-filetime-candidate" if timestamp_source == "bam_value_filetime" else "timestamp-candidate-validation-required",
        "source_value_names": sorted(str(name) for name in decoded_values),
        "source_value_count": len(decoded_values),
        "nearby_metadata_candidates": list(nearby_metadata_candidates or [])[:25],
        "native_scan_status": "bounded-path-sid-cluster" if source_format != "reg" else "registry-export-row",
        "row_layout_decode_status": "not-implemented-native-layout-required" if source_format != "reg" else "source-export-mapping",
        "execution_caveat": "BAM/DAM is a strong recent-execution pivot but should be correlated with Prefetch, SRUM, UserAssist, and event logs.",
        "requires_native_system_hive_validation": True,
        "report_grade_ready": False,
        "validation_required": True,
    }


def bam_dam_decode_profile(
    *,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    executable_path: str,
    user_sid: str,
    timestamp: str,
    timestamp_source: str,
    source_format: str = "reg",
) -> dict[str, object]:
    reportability_decision = execution_reportability_decision(
        artifact_type="bam-entry",
        artifact_scope="bam-dam-export" if source_format == "reg" else "system-hive-native-bam-dam-scan",
        report_grade=report_grade,
        validation_checks=validation_checks,
    )
    return {
        "profile_version": "bam-dam-decode-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "readiness_item_number": 15,
        "qc_prep_item_number": QC_PREP_EXECUTION_ITEM_NUMBERS["bam-entry"],
        "qc_prep_item_goal": "Deepen BAM/DAM binary value decoding and SID/path/timestamp correlation.",
        "commercial_gap_id": "#9",
        "artifact_family": "bam-dam",
        "source_format": source_format,
        "current_decode_level": "reg-export-mapping" if source_format == "reg" else "native-system-hive-string-pivot",
        "qc_prep_contract": {
            "implemented": [
                "reg-export BAM/DAM row mapping",
                "native SYSTEM hive bounded SID/path/timestamp cluster scan",
                "device-path, user SID, FILETIME/timestamp-source, ControlSet, and source-offset normalization",
                "trusted-diff helper that compares SID, device path, timestamp, source key, and warning",
            ],
            "usable_outputs": ["bam-entry"],
            "validated_by_current_tests": [
                "native cluster SID/path/timestamp/source extraction",
                "trusted RECmd-style BAM/DAM diff pass",
                "SID mismatch blocking",
            ],
            "not_report_grade_until": [
                "native BAM/DAM binary value layout is decoded by Windows build",
                "ControlSet and rotated/disabled BAM edge cases are known-answer tested",
                "recent execution is correlated with Prefetch, SRUM, UserAssist, or Event Logs",
            ],
        },
        "decoded_components": {
            "sid": bool(user_sid),
            "path": bool(executable_path),
            "filetime_timestamp": timestamp_source == "bam_value_filetime" and bool(timestamp),
            "native_system_hive_binary_decode": bool(EXECUTION_NATIVE_CAPABILITIES["native_bam_system_hive_decode"]),
            "correlation_required": bool(validation_checks.get("requires_correlation", True)),
        },
        "timestamp_semantics": "bam-dam-last-execution-filetime-candidate"
        if timestamp_source == "bam_value_filetime"
        else "timestamp-candidate-validation-required",
        "reportability_decision": reportability_decision,
        "evidence_fields": {
            "user_sid": user_sid,
            "executable_path": executable_path,
            "timestamp": timestamp,
            "timestamp_source": timestamp_source,
        },
        "execution_artifact_validation_profile": execution_artifact_validation_profile(
            artifact_family="bam-dam",
            validation_checks=validation_checks,
            report_grade=report_grade,
            evidence_fields={
                "user_sid": user_sid,
                "executable_path": executable_path,
                "timestamp": timestamp,
                "timestamp_source": timestamp_source,
            },
        ),
        "required_independent_checks": [
            "decode SYSTEM hive BAM/DAM binary values natively",
            "validate SID/path/timestamp by Windows build and ControlSet",
            "correlate recent-execution claims with Prefetch, SRUM, Amcache, UserAssist, and Event Logs",
            "test broad Windows versions and disabled/rotated BAM edge cases",
        ],
        "standalone_execution_proof": False,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": list(report_grade.get("blockers") or []),
    }


def bam_dam_row_cluster_evidence(cluster: Mapping[str, object]) -> dict[str, object]:
    if not cluster:
        return {
            "cluster_status": "not-available",
            "validation_required": True,
            "report_grade_ready": False,
        }
    return {
        "cluster_status": "bounded-native-string-cluster",
        "source_offset": int(cluster.get("source_offset") or 0),
        "source_encoding": str(cluster.get("source_encoding") or ""),
        "cluster_window_bytes": BAM_DAM_ROW_CLUSTER_WINDOW_BYTES,
        "user_sid": str(cluster.get("user_sid") or ""),
        "nearby_string_count": int(cluster.get("nearby_string_count") or 0),
        "nearby_offsets": [int(value) for value in cluster.get("nearby_offsets", []) if str(value).isdigit()][:25]
        if isinstance(cluster.get("nearby_offsets"), list)
        else [],
        "timestamp_candidates": [str(value) for value in cluster.get("timestamp_candidates", [])][:25]
        if isinstance(cluster.get("timestamp_candidates"), list)
        else [],
        "nearby_metadata_candidates": [str(value) for value in cluster.get("nearby_metadata_candidates", [])][:25]
        if isinstance(cluster.get("nearby_metadata_candidates"), list)
        else [],
        "row_layout_decode_status": "not-implemented-cluster-only",
        "timestamp_semantics": (
            "nearby-string-timestamp-candidate-requires-filetime-row-validation"
            if cluster.get("timestamp_candidates")
            else "not-available"
        ),
        "validation_required": True,
        "report_grade_ready": False,
        "reportability_warning": (
            "Native BAM/DAM string clusters preserve SID/path/timestamp pivots only. "
            "Report-grade recent-execution claims need native SYSTEM hive binary value decoding, "
            "ControlSet validation, and cross-artifact correlation."
        ),
    }


def bam_dam_row_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_key: str,
    source_index: int,
    executable_path: str,
    user_sid: str,
    timestamp: str,
    timestamp_source: str,
    source_offset: int,
    row_cluster_evidence: Mapping[str, object],
    decode_profile: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    normalized_path = normalize_execution_path(executable_path)
    artifact_scope = bam_dam_artifact_scope(source_key)
    row_identity = {
        "source_format": source_format,
        "source_key": source_key,
        "source_index": source_index,
        "source_offset": source_offset,
        "control_set": bam_dam_control_set(source_key),
        "artifact_scope": artifact_scope,
        "user_sid": user_sid,
        "executable_path": executable_path,
        "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
        "normalized_path": normalized_path,
        "file_name": execution_file_name(executable_path),
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": "bam-dam-last-execution-filetime-candidate"
        if timestamp_source == "bam_value_filetime"
        else "timestamp-candidate-validation-required",
        "standalone_execution_proof": False,
        "correlation_required": True,
    }
    source_locator = {
        "viewer": "registry-export" if source_format == "reg" else "source-hex",
        "source_key": source_key,
        "source_offset": source_offset,
        "cluster_window_bytes": row_cluster_evidence.get("cluster_window_bytes", 0)
        if row_cluster_evidence
        else 0,
    }
    trusted_diff_contract = {
        "required_fields": execution_diff_required_fields("bam-dam"),
        "compare_fields": list(EXECUTION_DIFF_COMPARE_FIELDS),
        "trusted_tools": ["RECmd", "Velociraptor", "SYSTEM hive BAM/DAM parser"],
        "must_match": [
            "normalized path or device path",
            "user SID",
            "last-execution timestamp and timestamp source",
            "ControlSet/source key",
            "correlation warning wording",
        ],
    }
    manifest: dict[str, object] = {
        "manifest_version": "bam-dam-row-manifest-v1",
        "parser_version": PARSER_VERSION,
        "artifact_type": "bam-entry",
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "format": source_format,
            "viewer_locator": source_locator,
        },
        "row_identity": row_identity,
        "row_identity_hash": stable_execution_json_sha256(row_identity),
        "decode_profile": dict(decode_profile),
        "row_cluster_evidence": dict(row_cluster_evidence),
        "trusted_diff_contract": trusted_diff_contract,
        "validation_summary": {
            "report_grade_status": str(report_grade.get("status") or ""),
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or ["#9"]),
            "binary_filetime_validated": timestamp_source == "bam_value_filetime" and bool(timestamp),
            "native_system_hive_binary_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_bam_system_hive_decode"]),
            "controlset_attributed": bool(bam_dam_control_set(source_key)),
            "sid_present": bool(user_sid),
            "device_path_present": bool(row_identity["device_path"]),
            "trusted_parser_diff_required": True,
        },
        "reportability": {
            "allowed_use": "recent-execution-pivot-corroborate-before-testimony",
            "standalone_execution_proof": False,
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "blockers": sorted(
                set(str(item) for item in report_grade.get("blockers") or [])
                | {
                    "bam-dam-trusted-parser-diff-required",
                    "cross-artifact-correlation-required",
                    "controlset-sid-path-timestamp-validation-required",
                }
            ),
        },
    }
    manifest["manifest_sha256"] = stable_execution_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def bam_dam_artifact_scope(source_key: str) -> str:
    lowered = source_key.lower()
    if "\\services\\dam\\" in lowered:
        return "dam"
    if "\\services\\bam\\" in lowered:
        return "bam"
    return "bam-dam"


def bam_dam_control_set(source_key: str) -> str:
    match = re.search(r"\\(CurrentControlSet|ControlSet\d{3})\\", f"\\{source_key}", re.IGNORECASE)
    return match.group(1) if match else ""


def bam_dam_report_citation_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_key: str,
    source_index: int,
    executable_path: str,
    user_sid: str,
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
        "source_offset": source_offset,
        "user_sid": user_sid,
        "executable_path": executable_path,
        "device_path": executable_path if executable_path.lower().startswith("\\device\\") else "",
        "normalized_path": normalized_path,
        "file_name": execution_file_name(executable_path),
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": "bam-dam-last-execution-filetime-candidate"
        if timestamp_source == "bam_value_filetime"
        else "timestamp-candidate-validation-required",
    }
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "bam-dam-source",
            "ref_id": "bam-dam-source",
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
            "kind": "bam-dam-user-sid",
            "ref_id": "bam-dam-user-sid",
            "user_sid": user_sid,
            "sid_present": bool(user_sid),
        },
        {
            "kind": "bam-dam-program-identity",
            "ref_id": "bam-dam-program-identity",
            "normalized_path_sha256": stable_execution_json_sha256(normalized_path),
            "file_name": row_identity["file_name"],
            "device_path": row_identity["device_path"],
        },
        {
            "kind": "bam-dam-timestamp",
            "ref_id": "bam-dam-timestamp",
            "timestamp": timestamp,
            "timestamp_source": timestamp_source,
            "timestamp_semantics": row_identity["timestamp_semantics"],
            "required_validation": "native FILETIME row decode and ControlSet attribution",
        },
    ]
    if row_cluster_evidence:
        citation_refs.append(
            {
                "kind": "bam-dam-row-cluster",
                "ref_id": "bam-dam-row-cluster",
                "cluster_status": row_cluster_evidence.get("cluster_status", ""),
                "source_offset": row_cluster_evidence.get("source_offset", source_offset),
                "cluster_window_bytes": row_cluster_evidence.get("cluster_window_bytes", 0),
                "nearby_string_count": row_cluster_evidence.get("nearby_string_count", 0),
                "nearby_offsets": list(row_cluster_evidence.get("nearby_offsets") or [])[:25],
                "source_viewer_locator": {
                    "viewer": "source-hex",
                    "source_offset": row_cluster_evidence.get("source_offset", source_offset),
                    "length": row_cluster_evidence.get("cluster_window_bytes", BAM_DAM_ROW_CLUSTER_WINDOW_BYTES),
                },
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "bam-dam-report-citation-manifest-v1",
        "parser_version": PARSER_VERSION,
        "artifact_type": "bam-entry",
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
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or ["#9"]),
            "native_system_hive_binary_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_bam_system_hive_decode"]),
            "controlset_validation_required": True,
            "trusted_parser_diff_required": True,
        },
        "reportability": {
            "allowed_use": "recent-execution-pivot-corroborate-before-testimony",
            "standalone_execution_proof": False,
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "blockers": sorted(
                set(str(item) for item in report_grade.get("blockers") or [])
                | {"bam-dam-native-system-hive-validation-required", "cross-artifact-correlation-required"}
            ),
        },
    }
    manifest["manifest_sha256"] = stable_execution_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def collect_bam_dam_candidate_clusters(occurrences: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    nearby_occurrences = occurrence_window_lookup(occurrences, BAM_DAM_ROW_CLUSTER_WINDOW_BYTES)
    path_occurrences = [
        item
        for item in occurrences
        if looks_like_executable_path(str(item.get("text") or ""))
    ]
    clusters: dict[str, dict[str, object]] = {}
    for item in sorted(path_occurrences, key=lambda row: int(row.get("offset") or 0)):
        executable_path = str(item.get("text") or "")
        normalized_path = normalize_execution_path(executable_path)
        if not normalized_path:
            continue
        source_offset = int(item.get("offset") or 0)
        nearby = nearby_occurrences(source_offset)
        user_sid = next(
            (
                match.group(0)
                for candidate in nearby
                for match in re.finditer(r"S-\d(?:-\d+)+", str(candidate.get("text") or ""))
            ),
            "",
        )
        source_key = next(
            (
                str(candidate.get("text") or "")
                for candidate in nearby
                if "\\services\\bam\\" in str(candidate.get("text") or "").lower()
                or "\\services\\dam\\" in str(candidate.get("text") or "").lower()
            ),
            "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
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
        metadata_candidates = bam_dam_metadata_candidates(executable_path, nearby)
        existing = clusters.get(normalized_path)
        cluster = {
            "executable_path": executable_path,
            "normalized_path": normalized_path,
            "source_offset": source_offset,
            "source_encoding": str(item.get("encoding") or ""),
            "source_key": source_key,
            "user_sid": user_sid,
            "nearby_string_count": len(nearby),
            "nearby_offsets": sorted({int(candidate.get("offset") or 0) for candidate in nearby})[:100],
            "timestamp_candidates": timestamp_candidates,
            "nearby_metadata_candidates": metadata_candidates,
            "parser_confidence": min(
                0.72,
                0.5
                + (0.08 if user_sid else 0)
                + (0.06 if timestamp_candidates else 0)
                + (0.04 if normalized_path.startswith("\\device\\") else 0),
            ),
        }
        if existing is None or bool(user_sid) > bool(existing.get("user_sid")):
            clusters[normalized_path] = cluster
    return sorted(clusters.values(), key=lambda row: (str(row.get("user_sid") or ""), int(row.get("source_offset") or 0)))[:100]


def bam_dam_metadata_candidates(executable_path: str, nearby: Sequence[Mapping[str, object]]) -> list[str]:
    blocked = {normalize_execution_path(executable_path)}
    values: list[str] = []
    for candidate in nearby:
        text = " ".join(str(candidate.get("text") or "").split()).strip()
        if not text or normalize_execution_path(text) in blocked:
            continue
        lowered = text.lower()
        if looks_like_executable_path(text) or parse_timestamp_value(text):
            continue
        if len(text) < 3 or len(text) > 220:
            continue
        if "\\services\\bam\\" in lowered or "\\services\\dam\\" in lowered or re.search(r"S-\d(?:-\d+)+", text):
            values.append(text)
    return list(unique_preserve_order(values))[:25]
