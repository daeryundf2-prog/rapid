"""Windows execution artifacts: Amcache, ShimCache, BAM/DAM, UserAssist, SRUM, and PowerShell history."""

from __future__ import annotations

from ..._shared import file_hashes, parse_hex_bytes
from .amcache import build_native_amcache_records
from .amcache_evidence import (
    amcache_row_manifest,
    amcache_schema_version_profile,
    collect_amcache_candidate_clusters,
)
from .bam_dam import build_native_bam_dam_records
from .bam_dam_evidence import bam_dam_row_manifest, collect_bam_dam_candidate_clusters
from .constants import POWERSHELL_HISTORY, SUSPICIOUS_COMMAND_TERMS
from .powershell_history import collect_powershell_history
from .provider import WindowsExecutionProvider
from .registry_export import parse_execution_reg_export, parse_reg_value
from .shimcache import build_native_shimcache_records
from .shimcache_evidence import (
    collect_shimcache_candidate_clusters,
    shimcache_layout_profile,
    shimcache_row_manifest,
)
from .srum_database import (
    build_srum_database_inventory_record,
    collect_srum_dat_inventory,
)
from .srum_export import collect_srum_imports
from .srum_schema_rows import (
    build_srum_schema_row_record,
    build_srum_schema_row_records,
    srum_schema_row_identity,
)
from .string_scan import (
    iter_ascii_string_occurrences,
    iter_registry_like_string_occurrences,
    iter_utf16le_string_occurrences,
    occurrence_window_lookup,
)
from .trusted_diff import build_execution_artifact_trusted_diff
from .userassist import build_native_userassist_records
from .values import number_value, numeric_total

__all__ = [
    "POWERSHELL_HISTORY",
    "SUSPICIOUS_COMMAND_TERMS",
    "WindowsExecutionProvider",
    "amcache_row_manifest",
    "amcache_schema_version_profile",
    "bam_dam_row_manifest",
    "build_execution_artifact_trusted_diff",
    "build_native_amcache_records",
    "build_native_bam_dam_records",
    "build_native_shimcache_records",
    "build_native_userassist_records",
    "build_srum_database_inventory_record",
    "build_srum_schema_row_record",
    "build_srum_schema_row_records",
    "collect_amcache_candidate_clusters",
    "collect_bam_dam_candidate_clusters",
    "collect_powershell_history",
    "collect_shimcache_candidate_clusters",
    "collect_srum_dat_inventory",
    "collect_srum_imports",
    "file_hashes",
    "iter_ascii_string_occurrences",
    "iter_registry_like_string_occurrences",
    "iter_utf16le_string_occurrences",
    "number_value",
    "numeric_total",
    "occurrence_window_lookup",
    "parse_execution_reg_export",
    "parse_hex_bytes",
    "parse_reg_value",
    "shimcache_layout_profile",
    "shimcache_row_manifest",
    "srum_schema_row_identity",
]
