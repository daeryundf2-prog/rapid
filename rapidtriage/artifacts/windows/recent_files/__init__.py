"""Windows Recent items: Shell Link (.lnk) files and Jump Lists."""

from __future__ import annotations

from ..._shared import file_hashes
from ..._shared import filetime_to_iso as windows_filetime_to_iso
from .appid_index import build_appid_index, prefetch_device_path_to_drive
from .cfb import parse_cfb_directory_entries, parse_ole_compound_streams
from .constants import (
    JUMPLIST_CAPABILITIES,
    LNK_CLSID,
    LNK_HEADER_SIZE,
    MAX_DESTLIST_STREAM_BYTES,
    MAX_OLE_STREAM_BYTES,
    RECENT_ROOT,
)
from .destlist import parse_destlist_metadata
from .jumplist import appid_resolution_fields, extract_jumplist_destinations
from .jumplist_review import jumplist_core_accuracy_gates
from .link_info import join_lnk_base_suffix, parse_lnk_link_info
from .lnk import (
    lnk_structural_length,
    parse_lnk_extra_data,
    parse_lnk_metadata,
    parse_lnk_metadata_from_bytes,
    parse_lnk_tracker_data_block,
)
from .lnk_review import lnk_core_accuracy_gates, lnk_target_context_citation_profile
from .provider import WindowsRecentFilesProvider
from .trusted_diff import build_jumplist_trusted_diff, build_lnk_trusted_diff
from .values import extract_windows_paths

__all__ = [
    "JUMPLIST_CAPABILITIES",
    "LNK_CLSID",
    "LNK_HEADER_SIZE",
    "MAX_DESTLIST_STREAM_BYTES",
    "MAX_OLE_STREAM_BYTES",
    "RECENT_ROOT",
    "WindowsRecentFilesProvider",
    "appid_resolution_fields",
    "build_appid_index",
    "build_jumplist_trusted_diff",
    "build_lnk_trusted_diff",
    "extract_jumplist_destinations",
    "extract_windows_paths",
    "file_hashes",
    "join_lnk_base_suffix",
    "jumplist_core_accuracy_gates",
    "lnk_core_accuracy_gates",
    "lnk_structural_length",
    "lnk_target_context_citation_profile",
    "parse_cfb_directory_entries",
    "parse_destlist_metadata",
    "parse_lnk_extra_data",
    "parse_lnk_link_info",
    "parse_lnk_metadata",
    "parse_lnk_metadata_from_bytes",
    "parse_lnk_tracker_data_block",
    "parse_ole_compound_streams",
    "prefetch_device_path_to_drive",
    "windows_filetime_to_iso",
]
