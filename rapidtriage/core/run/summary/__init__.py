"""Run summary and processing summary builders."""

from __future__ import annotations

from .counts import (
    count_artifact_types,
    count_matched_keywords,
    count_warning_levels,
    derive_counts,
)
from .disclosures import build_run_disclosures
from .highlights import (
    collect_preferred_candidates,
    summarize_document_hits,
    summarize_file_candidates,
    summarize_large_file_candidates,
)
from .processing import build_processing_summary, infer_processing_profile_label
from .run_summary import build_run_summary

__all__ = [
    "build_processing_summary",
    "build_run_disclosures",
    "build_run_summary",
    "collect_preferred_candidates",
    "count_artifact_types",
    "count_matched_keywords",
    "count_warning_levels",
    "derive_counts",
    "infer_processing_profile_label",
    "summarize_document_hits",
    "summarize_file_candidates",
    "summarize_large_file_candidates",
]
