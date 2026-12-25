"""Run summary, processing summary, and profile builders."""

from __future__ import annotations

from .counts import (
    count_artifact_types,
    count_matched_keywords,
    count_warning_levels,
    derive_counts,
)
from .disclosures import build_run_disclosures
from .earlier_extraction import earlier_extraction_warnings
from .highlights import (
    collect_preferred_candidates,
    summarize_document_hits,
    summarize_file_candidates,
    summarize_large_file_candidates,
)
from .large_data_profiles import (
    build_functional_large_data_profile,
    build_functional_large_data_profiles,
    build_runtime_defensibility_profile,
    build_runtime_defensibility_profiles,
    build_streaming_parser_boundary_manifest,
    streaming_parser_stage_row,
)
from .processing import build_processing_summary, infer_processing_profile_label
from .run_summary import build_run_summary

__all__ = [
    "build_functional_large_data_profile",
    "build_functional_large_data_profiles",
    "build_processing_summary",
    "build_run_disclosures",
    "build_run_summary",
    "build_runtime_defensibility_profile",
    "build_runtime_defensibility_profiles",
    "build_streaming_parser_boundary_manifest",
    "collect_preferred_candidates",
    "count_artifact_types",
    "count_matched_keywords",
    "count_warning_levels",
    "derive_counts",
    "earlier_extraction_warnings",
    "infer_processing_profile_label",
    "streaming_parser_stage_row",
    "summarize_document_hits",
    "summarize_file_candidates",
    "summarize_large_file_candidates",
]
