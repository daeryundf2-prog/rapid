"""Windows Prefetch (SCCA and MAM-compressed) execution artifacts."""

from __future__ import annotations

from ..xpress_huffman import MAX_OUTPUT_BYTES
from ..xpress_huffman import decompress as python_xpress_huffman_decompress
from .constants import (
    MAM_RUN_OUTPUT_BUDGET,
    MAX_PREFETCH_DIRECTORY_STRINGS,
    MAX_PREFETCH_FILE_BYTES,
    MAX_PREFETCH_REFERENCE_ROWS,
    MAX_REFERENCED_FILES,
)
from .mam import MAM_RUN_BUDGET, MamRunBudget, decompress_mam_prefetch
from .provider import WindowsPrefetchProvider
from .records import run_budget_fields
from .review import prefetch_core_accuracy_gates
from .scca import decode_scca_structure, prefetch_header_hints
from .trusted_diff import build_prefetch_trusted_diff
from .values import prefetch_executable_entry

__all__ = [
    "MAM_RUN_BUDGET",
    "MAM_RUN_OUTPUT_BUDGET",
    "MAX_OUTPUT_BYTES",
    "MAX_PREFETCH_DIRECTORY_STRINGS",
    "MAX_PREFETCH_FILE_BYTES",
    "MAX_PREFETCH_REFERENCE_ROWS",
    "MAX_REFERENCED_FILES",
    "MamRunBudget",
    "WindowsPrefetchProvider",
    "build_prefetch_trusted_diff",
    "decode_scca_structure",
    "decompress_mam_prefetch",
    "prefetch_core_accuracy_gates",
    "prefetch_executable_entry",
    "prefetch_header_hints",
    "python_xpress_huffman_decompress",
    "run_budget_fields",
]
