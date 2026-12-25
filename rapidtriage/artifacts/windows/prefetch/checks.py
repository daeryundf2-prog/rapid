"""Header, run-time and section checks of one Prefetch file."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone

from .constants import (
    MAX_REASONABLE_RUN_COUNT,
    PREFETCH_VERSION_LAYOUTS,
)
from .values import parse_iso_datetime


def prefetch_validation_checks(
    *,
    is_scca: bool,
    prefetch_version: int,
    blob_size: int,
    declared_file_size: int,
    run_count: int,
    run_times: list[str],
    referenced_paths: list[str],
    volume_candidates: list[dict[str, object]],
    compression_probe: Mapping[str, object] | None = None,
    section_bounds_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    compression = compression_probe or {}
    section_profile = section_bounds_profile or {}
    now = datetime.now(tz=timezone.utc)
    parsed_run_times = [parse_iso_datetime(item) for item in run_times]
    valid_run_times = [item for item in parsed_run_times if item is not None]
    file_size_matches_declared = None
    if declared_file_size > 0:
        file_size_matches_declared = declared_file_size == blob_size
    return {
        "has_scca_signature": is_scca,
        "compressed_prefetch_detected": bool(compression.get("detected")),
        "compressed_prefetch_status_recorded": bool(compression.get("decompression_status")),
        "compressed_prefetch_decompressed": False,
        "supported_common_layout": prefetch_version in PREFETCH_VERSION_LAYOUTS,
        "declared_file_size": declared_file_size,
        "actual_file_size": blob_size,
        "file_size_matches_declared": file_size_matches_declared,
        "run_count_present": run_count > 0,
        "run_count_plausible": 0 <= run_count <= MAX_REASONABLE_RUN_COUNT,
        "last_run_times_present": bool(run_times),
        "last_run_time_count": len(run_times),
        "last_run_times_parseable": len(valid_run_times) == len(run_times),
        "last_run_times_not_future": all(item <= now for item in valid_run_times),
        "has_referenced_paths": bool(referenced_paths),
        "referenced_path_count": len(referenced_paths),
        "has_volume_candidates": bool(volume_candidates),
        "volume_candidate_count": len(volume_candidates),
        "section_bounds_profile_emitted": bool(section_profile),
        "section_count_declared": int(section_profile.get("section_count_declared") or 0),
        "declared_sections_within_file": bool(section_profile.get("declared_sections_within_file")),
        "full_file_metrics_decoded": False,
        "full_volume_table_decoded": False,
    }
