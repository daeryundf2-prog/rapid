"""ShimCache string clusters, layout profile, and row manifests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .constants import (
    SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES,
)
from .string_scan import (
    executable_path_occurrences,
    nearby_offsets,
    nearby_timestamps,
    occurrence_window_lookup,
)
from .values import (
    execution_file_name,
    execution_first_value,
    looks_like_executable_path,
    normalize_execution_path,
    parse_timestamp_value,
    unique_preserve_order,
)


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
        layout_family = "not-determined-hive-string-scan"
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
        "artifact_family": "shimcache-appcompatcache",
        "source_format": source_format,
        "source_key": source_key,
        "layout_family": layout_family,
        "os_build": os_build,
        "os_build_status": "declared" if os_build else "unknown-layout-validation-required",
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
    }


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
    }


def collect_shimcache_candidate_clusters(occurrences: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    nearby_occurrences = occurrence_window_lookup(occurrences, SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES)
    path_occurrences = executable_path_occurrences(occurrences)
    clusters: dict[str, dict[str, object]] = {}
    for item in path_occurrences:
        executable_path = str(item.get("text") or "")
        normalized_path = normalize_execution_path(executable_path)
        if not normalized_path:
            continue
        source_offset = int(item.get("offset") or 0)
        nearby = nearby_occurrences(source_offset)
        timestamp_candidates = nearby_timestamps(nearby, source_offset)
        metadata_candidates = shimcache_metadata_candidates(executable_path, nearby)
        existing = clusters.get(normalized_path)
        cluster = {
            "executable_path": executable_path,
            "normalized_path": normalized_path,
            "source_offset": source_offset,
            "source_encoding": str(item.get("encoding") or ""),
            "nearby_string_count": len(nearby),
            "nearby_offsets": nearby_offsets(nearby),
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
    return sorted(clusters.values(), key=lambda row: int(row.get("source_offset") or 0))[:100]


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
