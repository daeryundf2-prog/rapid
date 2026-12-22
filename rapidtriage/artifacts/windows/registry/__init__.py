"""Windows Registry artifacts: native regf hive walks and .reg exports."""

from __future__ import annotations

from ..._shared import (
    counter_items,
    decode_utf16le_string,
    file_hashes,
    read_u16,
    read_u32,
    read_u64,
    sha256_text,
)
from ..._shared import stable_json_sha256_lossy as stable_registry_json_sha256
from ..registry_depth import RegistryValueMap
from .analyst_review import registry_analyst_review_profile
from .cells import (
    iter_registry_cell_candidates,
    parse_registry_nk_cell,
    parse_registry_vk_cell,
    registry_value_type_name,
)
from .constants import (
    HIVE_BIN_BASE_OFFSET,
    MAX_HIVE_CELL_RECORDS,
    MAX_HIVE_CELL_SCAN_BYTES,
    MAX_HIVE_STRING_SCAN_BYTES,
)
from .hive import (
    NativeRegistryHive,
    RustRegistryHive,
    iter_registry_free_cell_candidates,
    parse_registry_hive_header,
)
from .mounts import (
    REGISTRY_HIVE_NAMES,
    RegistryCollectionContext,
    candidate_registry_hive_paths,
    earlier_installation_folder,
    hive_hint_from_path,
    is_earlier_windows_path,
    registry_hive_mount,
    registry_profile_folder,
)
from .provider import WindowsRegistryProvider, collect_registry_hive
from .recovery import (
    _RegistryRecoveryIndex,
    is_secret_value_cell,
    nearest_preceding_key,
    registry_allocator_neighbor_context,
    registry_neighbor_cell_summary,
    registry_value_data_preview,
)
from .reg_export import build_registry_record, collect_reg_export
from .summary import registry_native_summary_facts
from .system_hive import resolve_current_control_set
from .transaction_logs import (
    registry_transaction_disclosure,
    registry_transaction_log_evidence,
)
from .trusted_diff import build_registry_deleted_cell_diff, build_registry_key_tree_diff
from .values import (
    decode_registry_value_data,
    filetime_to_iso_ticks,
    registry_value_text,
)

__all__ = [
    "HIVE_BIN_BASE_OFFSET",
    "MAX_HIVE_CELL_RECORDS",
    "MAX_HIVE_CELL_SCAN_BYTES",
    "MAX_HIVE_STRING_SCAN_BYTES",
    "REGISTRY_HIVE_NAMES",
    "NativeRegistryHive",
    "RegistryCollectionContext",
    "RegistryValueMap",
    "RustRegistryHive",
    "WindowsRegistryProvider",
    "_RegistryRecoveryIndex",
    "build_registry_deleted_cell_diff",
    "build_registry_key_tree_diff",
    "build_registry_record",
    "candidate_registry_hive_paths",
    "collect_reg_export",
    "collect_registry_hive",
    "counter_items",
    "decode_registry_value_data",
    "decode_utf16le_string",
    "earlier_installation_folder",
    "file_hashes",
    "filetime_to_iso_ticks",
    "hive_hint_from_path",
    "is_earlier_windows_path",
    "is_secret_value_cell",
    "iter_registry_cell_candidates",
    "iter_registry_free_cell_candidates",
    "nearest_preceding_key",
    "parse_registry_hive_header",
    "parse_registry_nk_cell",
    "parse_registry_vk_cell",
    "read_u16",
    "read_u32",
    "read_u64",
    "registry_allocator_neighbor_context",
    "registry_analyst_review_profile",
    "registry_hive_mount",
    "registry_native_summary_facts",
    "registry_neighbor_cell_summary",
    "registry_profile_folder",
    "registry_transaction_disclosure",
    "registry_transaction_log_evidence",
    "registry_value_data_preview",
    "registry_value_text",
    "registry_value_type_name",
    "resolve_current_control_set",
    "sha256_text",
    "stable_registry_json_sha256",
]
