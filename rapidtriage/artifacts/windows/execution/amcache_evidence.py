"""Amcache string clusters, schema profiles, and row manifests."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .constants import (
    AMCACHE_ROW_CLUSTER_WINDOW_BYTES,
)
from .string_scan import (
    cluster_offsets,
    cluster_texts,
    executable_path_occurrences,
    nearby_offsets,
    nearby_timestamps,
    occurrence_window_lookup,
)
from .values import (
    display_name_for_execution_key,
    execution_file_name,
    looks_like_executable_path,
    normalize_execution_path,
    parse_timestamp_value,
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
    }


def amcache_row_cluster_evidence(cluster: Mapping[str, object]) -> dict[str, object]:
    if not cluster:
        return {
            "cluster_status": "not-available",
        }
    return {
        "cluster_status": "bounded-nearby-string-cluster",
        "source_offset": int(cluster.get("source_offset") or 0),
        "source_encoding": str(cluster.get("source_encoding") or ""),
        "cluster_window_bytes": AMCACHE_ROW_CLUSTER_WINDOW_BYTES,
        "nearby_string_count": int(cluster.get("nearby_string_count") or 0),
        "nearby_offsets": cluster_offsets(cluster),
        "sha1_candidates": cluster_texts(cluster, "sha1_candidates")[:25],
        "timestamp_candidates": cluster_texts(cluster, "timestamp_candidates")[:25],
        "metadata_candidates": cluster_texts(cluster, "metadata_candidates")[:25],
        "schema_decode_status": "not-implemented-cluster-only",
        "row_level_timestamp_status": (
            "nearby-string-timestamp-candidate" if cluster.get("timestamp_candidates") else "not-row-decoded"
        ),
        "reportability_warning": (
            "Nearby Amcache strings preserve review pivots, not decoded InventoryApplicationFile row semantics. "
            "Validate with AmcacheParser/RECmd before report-grade use."
        ),
    }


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
    }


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
    clusters: dict[str, dict[str, object]] = {}
    for item in executable_path_occurrences(occurrences):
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
        timestamp_candidates = nearby_timestamps(nearby, source_offset)
        metadata_candidates = amcache_metadata_candidates(executable_path, nearby)
        existing = clusters.get(normalized_path)
        cluster = {
            "executable_path": executable_path,
            "normalized_path": normalized_path,
            "source_offset": source_offset,
            "source_encoding": str(item.get("encoding") or ""),
            "nearby_string_count": len(nearby),
            "nearby_offsets": nearby_offsets(nearby),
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
