"""NTFS file-system artifacts: $MFT, $UsnJrnl, $LogFile, $I30, Recycle Bin, alternate streams and file signatures."""

from __future__ import annotations

import os
import subprocess
import tempfile

from ....core import collection_index
from ....core.ntfs_native import load_native_ntfs_parser
from ....core.provider_progress import PROVIDER_SCAN_REPORT_EVERY
from ..._shared import iter_csv_rows
from ..._walk import sorted_evidence_files
from .ads import (
    ADS_ROOT_ENV,
    ads_stream_family,
    collect_ads_stream_artifacts,
    collect_native_ads_stream_artifacts,
    collect_recovered_ads_artifacts,
    parse_zone_identifier,
)
from .constants import NTFS_FILE_ATTRIBUTE_NAMES
from .imports import (
    SUPPORTED_SUFFIXES,
    artifact_family,
    build_filesystem_record,
    iter_json_rows,
)
from .indx import (
    build_indx_entry_record,
    collect_ntfs_indx_artifacts,
    is_native_indx_path,
)
from .mft_attributes import (
    decode_mft_runlist,
    parse_file_name_attribute,
    parse_mft_attribute,
    parse_standard_information,
)
from .mft_paths import (
    build_mft_bounded_path_cache,
    mft_bounded_path_cache_profile,
    mft_preferred_file_name_entry,
    resolve_mft_bounded_path,
    same_mft_generation,
)
from .mft_records import parse_mft_record_headers, unreadable_mft_slots
from .mft_rows import build_mft_inventory_record, build_native_mft_record
from .mft_timestamps import mft_timestamp_stomping_analysis
from .provider import WindowsFilesystemProvider, collect_native_ntfs_artifacts
from .recycle_bin import collect_recycle_bin_artifacts
from .review import ntfs_core_accuracy_gates
from .signature_mismatch import (
    CONTENT_KIND_LABELS_KO,
    SIGNATURE_EXPECTED_KINDS_BY_EXTENSION,
    SIGNATURE_STRICT_MAGIC_KINDS,
    SIGNATURE_TOLERATED_EXTENSIONS,
    collect_signature_mismatch_artifacts,
    signature_mismatch_class,
)
from .signatures import (
    CONTENT_MAGIC_RULES,
    FILE_SIGNATURES,
    _blob_stats_native,
    _byte_entropy_python,
    _looks_like_text_python,
    byte_entropy,
    looks_like_text,
    sniff_content_kind,
)
from .source_files import (
    IMPORT_MEMORY_LIMIT,
    _import_source_version,
    file_hashes,
    read_prefix,
)
from .trusted_diff import (
    build_mft_trusted_diff,
    build_usn_state_replay_trusted_diff,
    build_usn_trusted_diff,
)
from .usn_paths import usn_bounded_mft_path_correlation
from .usn_records import parse_usn_record_at, parse_usn_record_scan
from .usn_replay import (
    usn_bounded_mft_replay_preview,
    usn_bounded_state_replay_preview,
    usn_delete_lifecycle_preview,
    usn_path_reliability_profile,
    usn_rename_pair_preview,
    usn_replay_inventory_profile,
    usn_state_replay_validation_profile,
    usn_timeline_review_candidates,
)
from .usn_rows import build_native_usn_record, usn_recovery_record
from .values import (
    FILETIME_OUT_OF_RANGE_ISO,
    extract_utf16_strings,
    filetime_to_iso,
    split_mft_reference,
)

__all__ = [
    "ADS_ROOT_ENV",
    "CONTENT_KIND_LABELS_KO",
    "CONTENT_MAGIC_RULES",
    "FILETIME_OUT_OF_RANGE_ISO",
    "FILE_SIGNATURES",
    "IMPORT_MEMORY_LIMIT",
    "NTFS_FILE_ATTRIBUTE_NAMES",
    "PROVIDER_SCAN_REPORT_EVERY",
    "SIGNATURE_EXPECTED_KINDS_BY_EXTENSION",
    "SIGNATURE_STRICT_MAGIC_KINDS",
    "SIGNATURE_TOLERATED_EXTENSIONS",
    "SUPPORTED_SUFFIXES",
    "WindowsFilesystemProvider",
    "_blob_stats_native",
    "_byte_entropy_python",
    "_import_source_version",
    "_looks_like_text_python",
    "ads_stream_family",
    "artifact_family",
    "build_filesystem_record",
    "build_indx_entry_record",
    "build_mft_bounded_path_cache",
    "build_mft_inventory_record",
    "build_mft_trusted_diff",
    "build_native_mft_record",
    "build_native_usn_record",
    "build_usn_state_replay_trusted_diff",
    "build_usn_trusted_diff",
    "byte_entropy",
    "collect_ads_stream_artifacts",
    "collect_native_ads_stream_artifacts",
    "collect_native_ntfs_artifacts",
    "collect_ntfs_indx_artifacts",
    "collect_recovered_ads_artifacts",
    "collect_recycle_bin_artifacts",
    "collect_signature_mismatch_artifacts",
    "collection_index",
    "decode_mft_runlist",
    "extract_utf16_strings",
    "file_hashes",
    "filetime_to_iso",
    "is_native_indx_path",
    "iter_csv_rows",
    "iter_json_rows",
    "load_native_ntfs_parser",
    "looks_like_text",
    "mft_bounded_path_cache_profile",
    "mft_preferred_file_name_entry",
    "mft_timestamp_stomping_analysis",
    "ntfs_core_accuracy_gates",
    "os",
    "parse_file_name_attribute",
    "parse_mft_attribute",
    "parse_mft_record_headers",
    "parse_standard_information",
    "parse_usn_record_at",
    "parse_usn_record_scan",
    "parse_zone_identifier",
    "read_prefix",
    "resolve_mft_bounded_path",
    "same_mft_generation",
    "signature_mismatch_class",
    "sniff_content_kind",
    "sorted_evidence_files",
    "split_mft_reference",
    "subprocess",
    "tempfile",
    "unreadable_mft_slots",
    "usn_bounded_mft_path_correlation",
    "usn_bounded_mft_replay_preview",
    "usn_bounded_state_replay_preview",
    "usn_delete_lifecycle_preview",
    "usn_path_reliability_profile",
    "usn_recovery_record",
    "usn_rename_pair_preview",
    "usn_replay_inventory_profile",
    "usn_state_replay_validation_profile",
    "usn_timeline_review_candidates",
]
