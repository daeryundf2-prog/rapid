"""Windows Search index (Windows.edb, Windows.db and export) artifacts."""

from __future__ import annotations

from ..._shared import file_hashes
from .constants import WINDOWS_SEARCH_TABLE_MARKERS
from .inventory import probe_edb_native_catalog
from .provider import WindowsSearchIndexProvider, iter_search_index_candidates
from .review import windows_search_core_accuracy_gates
from .row_candidates import build_search_row_candidates
from .trusted_diff import build_windows_edb_trusted_diff

__all__ = [
    "WINDOWS_SEARCH_TABLE_MARKERS",
    "WindowsSearchIndexProvider",
    "build_search_row_candidates",
    "build_windows_edb_trusted_diff",
    "file_hashes",
    "iter_search_index_candidates",
    "probe_edb_native_catalog",
    "windows_search_core_accuracy_gates",
]
