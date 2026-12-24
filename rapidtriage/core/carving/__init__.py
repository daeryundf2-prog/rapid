"""Bounded signature carving with resumable checkpoints."""

from __future__ import annotations

from .candidates import _build_candidate_entry, carve_buffer, carved_family
from .checkpoint import CARVE_CHECKPOINT_NAME, CARVE_RESUME_AUDIT, _write_checkpoint
from .run import (
    DEFAULT_MAX_CANDIDATES,
    DEFAULT_MAX_CARVE_BYTES,
    DEFAULT_MAX_SCAN_BYTES,
    partly_searched_row,
    run_bounded_carving,
)
from .scan import _scan_source
from .signatures import (
    CARVED_FAMILIES,
    PREWALK_BYTES,
    SIGNATURE_KINDS,
    SIGNATURES,
    STATUS_REJECTED,
    CarvingError,
    CarvingSignature,
    _select_signatures,
    normalize_extensions,
)
from .sources import SCAN_CHUNK_BYTES, _open_source

__all__ = [
    "CARVED_FAMILIES",
    "CARVE_CHECKPOINT_NAME",
    "CARVE_RESUME_AUDIT",
    "DEFAULT_MAX_CANDIDATES",
    "DEFAULT_MAX_CARVE_BYTES",
    "DEFAULT_MAX_SCAN_BYTES",
    "PREWALK_BYTES",
    "SCAN_CHUNK_BYTES",
    "SIGNATURES",
    "SIGNATURE_KINDS",
    "STATUS_REJECTED",
    "CarvingError",
    "CarvingSignature",
    "_build_candidate_entry",
    "_open_source",
    "_scan_source",
    "_select_signatures",
    "_write_checkpoint",
    "carve_buffer",
    "carved_family",
    "normalize_extensions",
    "partly_searched_row",
    "run_bounded_carving",
]
