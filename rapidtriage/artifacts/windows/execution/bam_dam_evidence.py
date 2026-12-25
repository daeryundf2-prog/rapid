"""BAM/DAM string clusters, decode profile, and row manifests."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .constants import (
    BAM_DAM_ROW_CLUSTER_WINDOW_BYTES,
)
from .string_scan import (
    executable_path_occurrences,
    nearby_offsets,
    nearby_timestamps,
    occurrence_window_lookup,
)
from .values import (
    execution_device_path,
    execution_file_name,
    looks_like_executable_path,
    normalize_execution_path,
    parse_timestamp_value,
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
        "device_path": execution_device_path(executable_path),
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
    }


def collect_bam_dam_candidate_clusters(occurrences: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    nearby_occurrences = occurrence_window_lookup(occurrences, BAM_DAM_ROW_CLUSTER_WINDOW_BYTES)
    path_occurrences = executable_path_occurrences(occurrences)
    clusters: dict[str, dict[str, object]] = {}
    for item in sorted(path_occurrences, key=lambda row: int(row.get("offset") or 0)):
        executable_path = str(item.get("text") or "")
        normalized_path = normalize_execution_path(executable_path)
        if not normalized_path:
            continue
        source_offset = int(item.get("offset") or 0)
        nearby = nearby_occurrences(source_offset)
        sids = list(
            unique_preserve_order(
                match.group(0)
                for candidate in nearby
                for match in re.finditer(r"S-\d(?:-\d+)+", str(candidate.get("text") or ""))
            )
        )
        timestamp_candidates = nearby_timestamps(nearby, source_offset)
        metadata_candidates = bam_dam_metadata_candidates(executable_path, nearby)
        existing = clusters.get(normalized_path)
        cluster = {
            "executable_path": executable_path,
            "normalized_path": normalized_path,
            "source_offset": source_offset,
            "source_encoding": str(item.get("encoding") or ""),
            "nearby_sid_candidates": sids,
            "nearby_string_count": len(nearby),
            "nearby_offsets": nearby_offsets(nearby),
            "timestamp_candidates": timestamp_candidates,
            "nearby_metadata_candidates": metadata_candidates,
            "parser_confidence": min(
                0.72,
                0.5
                + (0.08 if sids else 0)
                + (0.06 if timestamp_candidates else 0)
                + (0.04 if normalized_path.startswith("\\device\\") else 0),
            ),
        }
        if existing is None or bool(sids) > bool(existing.get("nearby_sid_candidates")):
            clusters[normalized_path] = cluster
    return sorted(clusters.values(), key=lambda row: int(row.get("source_offset") or 0))[:100]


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
