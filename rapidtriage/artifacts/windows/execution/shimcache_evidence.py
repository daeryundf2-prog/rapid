"""ShimCache string clusters, layout profile, and row manifests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .constants import (
    EXECUTION_DIFF_COMPARE_FIELDS,
    EXECUTION_NATIVE_CAPABILITIES,
    MAX_NATIVE_SHIMCACHE_SCAN_BYTES,
    PARSER_VERSION,
    QC_PREP_EXECUTION_ITEM_NUMBERS,
    SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES,
)
from .string_scan import occurrence_window_lookup
from .validation import (
    execution_artifact_validation_profile,
    execution_correlation_targets,
    execution_diff_required_fields,
    execution_reportability_decision,
)
from .values import (
    execution_file_name,
    execution_first_value,
    looks_like_executable_path,
    normalize_execution_path,
    parse_timestamp_value,
    stable_execution_json_sha256,
    unique_preserve_order,
)


def shimcache_row_cluster_evidence(cluster: Mapping[str, object]) -> dict[str, object]:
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
        "cluster_window_bytes": SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES,
        "cache_order": int(cluster.get("cache_order") or 0),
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
            "nearby-string-timestamp-candidate-not-execution-proof"
            if cluster.get("timestamp_candidates")
            else "not-available"
        ),
        "validation_required": True,
        "report_grade_ready": False,
        "reportability_warning": (
            "Native ShimCache/AppCompatCache string clusters preserve program path/order pivots only. "
            "They must not be reported as standalone execution proof without OS-build layout decoding, "
            "trusted parser diff, and cross-artifact correlation."
        ),
    }


def shimcache_layout_profile(
    *,
    source_format: str,
    source_key: str,
    executable_path: str,
    timestamp: str,
    timestamp_source: str,
    source_offset: int | None,
    cache_order: int | None,
    nearby_metadata_candidates: Sequence[str],
    decoded_values: Mapping[str, str],
) -> dict[str, object]:
    os_build = str(
        execution_first_value(
            decoded_values,
            "OSBuild",
            "WindowsBuild",
            "BuildLab",
            "CurrentBuild",
            "CurrentBuildNumber",
        )
        or ""
    ).strip()
    normalized_source = str(source_format or "").lower()
    layout_family = "registry-export-appcompatcache"
    if normalized_source != "reg":
        layout_family = "native-system-hive-appcompatcache-string-pivot"
    if os_build:
        layout_family = f"windows-{os_build}-appcompatcache-candidate"
    source_markers = [
        str(value)
        for value in nearby_metadata_candidates
        if any(marker in str(value).lower() for marker in ("appcompatcache", "appcompatflags", "controlset", "session manager"))
    ][:20]
    required_layout_features = {
        "os_build": bool(os_build),
        "source_key": bool(source_key),
        "executable_path": bool(executable_path),
        "cache_order": cache_order is not None,
        "source_offset": source_offset is not None,
        "timestamp_candidate": bool(timestamp),
        "not_execution_proof_caveat": True,
    }
    missing_features = [name for name, present in required_layout_features.items() if not present]
    return {
        "profile_version": "shimcache-layout-profile-v1",
        "commercial_gap_id": "#8",
        "artifact_family": "shimcache-appcompatcache",
        "source_format": source_format,
        "source_key": source_key,
        "layout_family": layout_family,
        "os_build": os_build,
        "os_build_status": "declared" if os_build else "unknown-layout-validation-required",
        "native_binary_layout_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_shimcache_binary_decode"]),
        "decoded_layout_status": (
            "trusted-export-row"
            if normalized_source == "reg"
            else "bounded-native-string-pivot-layout-not-decoded"
        ),
        "required_layout_features": required_layout_features,
        "missing_layout_features": missing_features,
        "source_markers": source_markers,
        "cache_order": cache_order,
        "source_offset": source_offset,
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": "os-version-dependent-and-not-proof-of-execution" if timestamp else "not-available",
        "standalone_execution_proof": False,
        "validation_required": True,
        "commercial_blockers": sorted(
            {
                "native-appcompatcache-layout-decoding-required",
                "os-build-layout-validation-required",
                "trusted-shimcache-parser-diff-required",
                "cross-artifact-execution-correlation-required",
            }
        ),
        "profile_hash": stable_execution_json_sha256(
            {
                "source_format": source_format,
                "source_key": source_key,
                "layout_family": layout_family,
                "os_build": os_build,
                "cache_order": cache_order,
                "source_offset": source_offset,
                "timestamp": timestamp,
                "timestamp_source": timestamp_source,
                "source_markers": source_markers,
                "missing_layout_features": missing_features,
            }
        ),
    }


def shimcache_row_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_key: str,
    source_index: int,
    executable_path: str,
    timestamp: str,
    timestamp_source: str,
    source_offset: int,
    cache_order: int | None,
    row_cluster_evidence: Mapping[str, object],
    layout_profile: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    normalized_path = normalize_execution_path(executable_path)
    row_identity = {
        "source_format": source_format,
        "source_key": source_key,
        "source_index": source_index,
        "source_offset": source_offset,
        "cache_order": cache_order,
        "executable_path": executable_path,
        "normalized_path": normalized_path,
        "file_name": execution_file_name(executable_path),
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": "os-version-dependent-and-not-proof-of-execution" if timestamp else "not-available",
        "os_build": layout_profile.get("os_build", ""),
        "layout_family": layout_profile.get("layout_family", ""),
        "standalone_execution_proof": False,
    }
    required_fields = execution_diff_required_fields("shimcache-appcompatcache")
    row_manifest: dict[str, object] = {
        "manifest_version": "shimcache-row-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_gap_id": "#8",
        "artifact_type": "shimcache-entry",
        "source": {
            "path": source_path,
            "sha256": source_hashes.get("sha256", ""),
            "format": source_format,
        },
        "row_identity": row_identity,
        "row_identity_hash": stable_execution_json_sha256(row_identity),
        "layout_profile": dict(layout_profile),
        "source_viewer_locator": {
            "viewer": "registry-export" if source_format == "reg" else "source-hex",
            "source_key": source_key,
            "source_offset": source_offset,
            "length": row_cluster_evidence.get("cluster_window_bytes", SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES)
            if row_cluster_evidence
            else 0,
        },
        "trusted_diff_contract": {
            "profile_version": "execution-artifact-trusted-diff-v1",
            "artifact_family": "shimcache-appcompatcache",
            "compare_fields": list(EXECUTION_DIFF_COMPARE_FIELDS),
            "required_fields": required_fields,
        },
        "validation_summary": {
            "report_grade_status": str(report_grade.get("status") or ""),
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or ["#8"]),
            "native_binary_layout_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_shimcache_binary_decode"]),
            "trusted_parser_diff_required": True,
            "os_build_layout_validation_required": True,
            "cross_artifact_execution_correlation_required": True,
            "row_cluster_status": str(row_cluster_evidence.get("cluster_status") or "not-available"),
        },
        "reportability": {
            "allowed_use": "program-presence-cache-order-pivot",
            "standalone_execution_proof": False,
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "blockers": sorted(
                set(str(item) for item in report_grade.get("blockers") or [])
                | {
                    "shimcache-not-proof-of-execution",
                    "os-build-layout-validation-required",
                    "trusted-shimcache-parser-diff-required",
                }
            ),
        },
        "large_data_controls": {
            "bounded_native_string_scan_bytes": MAX_NATIVE_SHIMCACHE_SCAN_BYTES,
            "row_cluster_window_bytes": SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES,
            "native_binary_layout_required_for_commercial_claims": True,
        },
    }
    row_manifest["manifest_sha256"] = stable_execution_json_sha256(
        {key: value for key, value in row_manifest.items() if key != "manifest_sha256"}
    )
    return row_manifest


def shimcache_report_citation_manifest(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    source_format: str,
    source_key: str,
    source_index: int,
    executable_path: str,
    timestamp: str,
    timestamp_source: str,
    source_offset: int,
    cache_order: int | None,
    row_cluster_evidence: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    normalized_path = normalize_execution_path(executable_path)
    row_identity = {
        "source_format": source_format,
        "source_key": source_key,
        "source_index": source_index,
        "source_offset": source_offset,
        "cache_order": cache_order,
        "executable_path": executable_path,
        "normalized_path": normalized_path,
        "file_name": execution_file_name(executable_path),
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": "os-version-dependent-and-not-proof-of-execution" if timestamp else "not-available",
    }
    citation_refs: list[dict[str, object]] = [
        {
            "kind": "shimcache-source",
            "ref_id": "shimcache-source",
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
            "kind": "shimcache-program-identity",
            "ref_id": "shimcache-program-identity",
            "normalized_path_sha256": stable_execution_json_sha256(normalized_path),
            "file_name": row_identity["file_name"],
            "standalone_execution_proof": False,
        },
        {
            "kind": "shimcache-cache-order-or-timestamp",
            "ref_id": "shimcache-cache-order-or-timestamp",
            "cache_order": cache_order,
            "timestamp": timestamp,
            "timestamp_source": timestamp_source,
            "timestamp_semantics": row_identity["timestamp_semantics"],
            "interpretation": "program-presence-cache-order-pivot",
            "standalone_execution_proof": False,
        },
        {
            "kind": "shimcache-caveat",
            "ref_id": "shimcache-caveat",
            "warning": "Presence in ShimCache/AppCompatCache is not proof the executable ran.",
            "required_correlation": execution_correlation_targets("shimcache-entry"),
        },
    ]
    if row_cluster_evidence:
        citation_refs.append(
            {
                "kind": "shimcache-row-cluster",
                "ref_id": "shimcache-row-cluster",
                "cluster_status": row_cluster_evidence.get("cluster_status", ""),
                "source_offset": row_cluster_evidence.get("source_offset", source_offset),
                "cache_order": row_cluster_evidence.get("cache_order", cache_order),
                "cluster_window_bytes": row_cluster_evidence.get("cluster_window_bytes", 0),
                "nearby_string_count": row_cluster_evidence.get("nearby_string_count", 0),
                "nearby_offsets": list(row_cluster_evidence.get("nearby_offsets") or [])[:25],
                "source_viewer_locator": {
                    "viewer": "source-hex",
                    "source_offset": row_cluster_evidence.get("source_offset", source_offset),
                    "length": row_cluster_evidence.get("cluster_window_bytes", SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES),
                },
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "shimcache-report-citation-manifest-v1",
        "parser_version": PARSER_VERSION,
        "artifact_type": "shimcache-entry",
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
            "commercial_gap_ids": list(report_grade.get("commercial_gap_ids") or ["#8"]),
            "native_binary_layout_decode_available": bool(EXECUTION_NATIVE_CAPABILITIES["native_shimcache_binary_decode"]),
            "os_build_layout_validation_required": True,
            "trusted_parser_diff_required": True,
        },
        "reportability": {
            "allowed_use": "program-presence-cache-order-pivot",
            "standalone_execution_proof": False,
            "ready_for_court_report": bool(report_grade.get("report_grade_ready")),
            "validation_required": not bool(report_grade.get("report_grade_ready")),
            "blockers": sorted(
                set(str(item) for item in report_grade.get("blockers") or [])
                | {"shimcache-not-proof-of-execution", "os-build-layout-validation-required"}
            ),
        },
    }
    manifest["manifest_sha256"] = stable_execution_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def shimcache_entry_evidence(
    *,
    key: str,
    executable_path: str,
    timestamp: str,
    timestamp_source: str,
    decoded_values: Mapping[str, str],
    source_format: str = "reg",
    source_offset: int | None = None,
    cache_order: int | None = None,
    nearby_metadata_candidates: Sequence[str] | None = None,
) -> dict[str, object]:
    return {
        "source_key": key,
        "source_format": source_format,
        "source_offset": source_offset,
        "cache_order": cache_order,
        "normalized_path": normalize_execution_path(executable_path),
        "file_name": execution_file_name(executable_path),
        "path_present": bool(executable_path),
        "timestamp": timestamp,
        "timestamp_source": timestamp_source,
        "timestamp_semantics": "shimcache-timestamp-is-version-dependent-and-not-proof-of-execution" if timestamp else "not-available",
        "source_value_names": sorted(str(name) for name in decoded_values),
        "source_value_count": len(decoded_values),
        "nearby_metadata_candidates": list(nearby_metadata_candidates or [])[:25],
        "native_scan_status": "bounded-path-cluster" if source_format != "reg" else "registry-export-row",
        "row_layout_decode_status": "not-implemented-native-layout-required" if source_format != "reg" else "source-export-mapping",
        "execution_caveat": "ShimCache/AppCompatCache can show program presence/order, but it is not standalone proof of execution.",
        "requires_os_version_layout_validation": True,
        "report_grade_ready": False,
        "validation_required": True,
    }


def shimcache_execution_caveat_profile(
    *,
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    executable_path: str,
    timestamp: str,
    source_format: str = "reg",
) -> dict[str, object]:
    reportability_decision = execution_reportability_decision(
        artifact_type="shimcache-entry",
        artifact_scope="shimcache-export" if source_format == "reg" else "system-hive-native-shimcache-scan",
        report_grade=report_grade,
        validation_checks=validation_checks,
    )
    return {
        "profile_version": "shimcache-caveat-v1",
        "commercial_batch_id": "commercial-uplift-011-015",
        "readiness_item_number": 15,
        "qc_prep_item_number": QC_PREP_EXECUTION_ITEM_NUMBERS["shimcache-entry"],
        "qc_prep_item_goal": (
            "Deepen ShimCache/AppCompatCache OS-version binary layouts and preserve the "
            "not-direct-execution-proof analyst warning."
        ),
        "commercial_gap_id": "#8",
        "artifact_family": "shimcache-appcompatcache",
        "source_format": source_format,
        "current_decode_level": "reg-export-mapping" if source_format == "reg" else "native-system-hive-string-pivot",
        "qc_prep_contract": {
            "implemented": [
                "reg-export ShimCache mapping",
                "native SYSTEM hive bounded AppCompatCache path cluster scan",
                "cache-order, source-offset, timestamp-candidate, and caveat preservation",
                "trusted-diff helper that compares path/order/offset/timestamp/warning",
            ],
            "usable_outputs": ["shimcache-entry"],
            "validated_by_current_tests": [
                "native cluster order/offset preservation",
                "trusted AppCompatCacheParser-style diff pass",
                "order mismatch blocking",
                "not-proof-of-execution UX wording",
            ],
            "not_report_grade_until": [
                "OS-build-specific binary AppCompatCache layouts are decoded",
                "malformed layout fixtures and known-answer image diffs pass",
                "execution claims are corroborated by independent artifacts",
            ],
        },
        "standalone_execution_proof": False,
        "interpretation": "program-presence-and-cache-order-candidate",
        "timestamp_semantics": "os-version-dependent-and-not-proof-of-execution" if timestamp else "not-available",
        "reportability_decision": reportability_decision,
        "decoded_components": {
            "path_candidate": bool(executable_path),
            "timestamp_candidate": bool(timestamp),
            "cache_order_candidate": bool(validation_checks.get("has_cache_order")),
            "source_offset_candidate": bool(validation_checks.get("has_source_offset") or validation_checks.get("has_source_offsets")),
            "native_binary_layout_decode": bool(EXECUTION_NATIVE_CAPABILITIES["native_shimcache_binary_decode"]),
            "correlation_required": bool(validation_checks.get("requires_correlation", True)),
        },
        "evidence_fields": {
            "executable_path": executable_path,
            "timestamp": timestamp,
        },
        "execution_artifact_validation_profile": execution_artifact_validation_profile(
            artifact_family="shimcache-appcompatcache",
            validation_checks=validation_checks,
            report_grade=report_grade,
            evidence_fields={"executable_path": executable_path, "timestamp": timestamp},
        ),
        "required_independent_checks": [
            "select AppCompatCache binary layout by OS build",
            "validate cache order and timestamp interpretation against known-answer images",
            "correlate with Prefetch, Amcache, BAM/DAM, UserAssist, SRUM, and Event Logs before execution claims",
            "preserve the UX warning that ShimCache is not proof of execution",
        ],
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": list(report_grade.get("blockers") or []),
    }


def collect_shimcache_candidate_clusters(occurrences: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    nearby_occurrences = occurrence_window_lookup(occurrences, SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES)
    path_occurrences = [
        item
        for item in occurrences
        if looks_like_executable_path(str(item.get("text") or ""))
    ]
    clusters: dict[str, dict[str, object]] = {}
    for cache_order, item in enumerate(sorted(path_occurrences, key=lambda row: int(row.get("offset") or 0))):
        executable_path = str(item.get("text") or "")
        normalized_path = normalize_execution_path(executable_path)
        if not normalized_path:
            continue
        source_offset = int(item.get("offset") or 0)
        nearby = nearby_occurrences(source_offset)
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
        metadata_candidates = shimcache_metadata_candidates(executable_path, nearby)
        existing = clusters.get(normalized_path)
        cluster = {
            "executable_path": executable_path,
            "normalized_path": normalized_path,
            "source_offset": source_offset,
            "source_encoding": str(item.get("encoding") or ""),
            "cache_order": cache_order,
            "nearby_string_count": len(nearby),
            "nearby_offsets": sorted({int(candidate.get("offset") or 0) for candidate in nearby})[:100],
            "timestamp_candidates": timestamp_candidates,
            "nearby_metadata_candidates": metadata_candidates,
            "parser_confidence": min(
                0.68,
                0.5
                + (0.06 if timestamp_candidates else 0)
                + (0.04 if metadata_candidates else 0)
                + (0.04 if "\\windows\\" in normalized_path or "\\program files" in normalized_path else 0),
            ),
        }
        if existing is None or source_offset < int(existing.get("source_offset") or source_offset + 1):
            clusters[normalized_path] = cluster
    return sorted(clusters.values(), key=lambda row: (int(row.get("cache_order") or 0), int(row.get("source_offset") or 0)))[:100]


def shimcache_metadata_candidates(executable_path: str, nearby: Sequence[Mapping[str, object]]) -> list[str]:
    blocked = {normalize_execution_path(executable_path)}
    values: list[str] = []
    for candidate in nearby:
        text = " ".join(str(candidate.get("text") or "").split()).strip()
        if not text or normalize_execution_path(text) in blocked:
            continue
        lowered = text.lower()
        if looks_like_executable_path(text):
            continue
        if parse_timestamp_value(text):
            continue
        if len(text) < 3 or len(text) > 200:
            continue
        if any(marker in lowered for marker in ("appcompatcache", "appcompatflags", "controlset", "session manager")):
            values.append(text)
            continue
        if lowered.startswith(("windows ", "microsoft ", "program ")):
            values.append(text)
    return list(unique_preserve_order(values))[:25]
