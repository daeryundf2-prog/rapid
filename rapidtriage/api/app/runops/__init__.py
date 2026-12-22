"""Run-level API payloads: previews, source search, submission, validation package and artifact export."""

from __future__ import annotations

from .artifact_export import build_run_artifact_export
from .resume_tokens import (
    decode_source_search_file_resume_token,
    decode_source_search_resume_token,
    encode_source_search_file_resume_token,
    encode_source_search_resume_token,
)
from .search_actions import (
    attach_search_result_source_actions,
    build_search_result_source_action_profile,
    review_source_for_search_match,
)
from .source_preview import (
    build_archived_source_api_preview,
    build_directory_metadata,
    build_directory_preview,
    build_run_output_preview,
    build_source_metadata,
    build_source_preview,
    build_source_text,
)
from .source_search import (
    build_archived_source_search,
    build_source_search,
    enrich_source_search_matches,
    max_plain_text_bytes_for_profile,
    source_search_citation_profile,
    source_search_profile,
    source_search_report_draft_profile,
)
from .submission import (
    build_run_case_report,
    build_run_submission_manifest,
    load_run_review_payload,
    write_case_report_audit,
    write_submission_audit,
)
from .text_scan import (
    search_binary_file,
    search_large_byte_window_file,
    search_plain_text_file,
    search_text_content,
)
from .validation_package import (
    build_commercial_readiness_api_payload,
    build_run_validation_package,
    write_run_validation_package_audit,
)
from .viewer_workflow import (
    build_run_viewer_item_coverage,
    build_run_viewer_route_rows,
    build_run_viewer_source_validation_row,
    build_run_viewer_workflow_validation,
    collect_run_viewer_workflow_source_candidates,
)

__all__ = [
    "attach_search_result_source_actions",
    "build_archived_source_api_preview",
    "build_archived_source_search",
    "build_commercial_readiness_api_payload",
    "build_directory_metadata",
    "build_directory_preview",
    "build_run_artifact_export",
    "build_run_case_report",
    "build_run_output_preview",
    "build_run_submission_manifest",
    "build_run_validation_package",
    "build_run_viewer_item_coverage",
    "build_run_viewer_route_rows",
    "build_run_viewer_source_validation_row",
    "build_run_viewer_workflow_validation",
    "build_search_result_source_action_profile",
    "build_source_metadata",
    "build_source_preview",
    "build_source_search",
    "build_source_text",
    "collect_run_viewer_workflow_source_candidates",
    "decode_source_search_file_resume_token",
    "decode_source_search_resume_token",
    "encode_source_search_file_resume_token",
    "encode_source_search_resume_token",
    "enrich_source_search_matches",
    "load_run_review_payload",
    "max_plain_text_bytes_for_profile",
    "review_source_for_search_match",
    "search_binary_file",
    "search_large_byte_window_file",
    "search_plain_text_file",
    "search_text_content",
    "source_search_citation_profile",
    "source_search_profile",
    "source_search_report_draft_profile",
    "write_case_report_audit",
    "write_run_validation_package_audit",
    "write_submission_audit",
]
