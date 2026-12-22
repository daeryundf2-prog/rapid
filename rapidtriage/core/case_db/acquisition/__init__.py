"""Acquisition metadata records and evidence-contamination warnings."""

from __future__ import annotations

from .contamination import build_evidence_contamination_warnings
from .metadata import build_acquisition_metadata_record

__all__ = [
    "build_acquisition_metadata_record",
    "build_evidence_contamination_warnings",
]
