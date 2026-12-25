"""Windows Prefetch (SCCA and MAM-compressed) execution artifacts."""

from __future__ import annotations

from ..xpress_huffman import MAX_OUTPUT_BYTES
from .constants import MAX_PREFETCH_DIRECTORY_STRINGS, MAX_REFERENCED_FILES
from .mam import MAM_RUN_BUDGET, MamRunBudget, decompress_mam_prefetch
from .provider import WindowsPrefetchProvider
from .records import run_budget_fields
from .review import prefetch_core_accuracy_gates
from .scca import decode_scca_structure, prefetch_header_hints
from .values import prefetch_executable_entry

__all__ = [
    "MAM_RUN_BUDGET",
    "MAX_OUTPUT_BYTES",
    "MAX_PREFETCH_DIRECTORY_STRINGS",
    "MAX_REFERENCED_FILES",
    "MamRunBudget",
    "WindowsPrefetchProvider",
    "decode_scca_structure",
    "decompress_mam_prefetch",
    "prefetch_core_accuracy_gates",
    "prefetch_executable_entry",
    "prefetch_header_hints",
    "run_budget_fields",
]
