"""Evidence format detection, tool preflight, and recovery guidance."""

from __future__ import annotations

from .identification import ADAPTERS, identify_evidence, supported_evidence_formats
from .other_sources import FolderAdapter
from .raw_and_iso import discover_raw_parts_for_guidance
from .recovery_unlock import discover_snapshot_candidates

__all__ = [
    "ADAPTERS",
    "FolderAdapter",
    "discover_raw_parts_for_guidance",
    "discover_snapshot_candidates",
    "identify_evidence",
    "supported_evidence_formats",
]
