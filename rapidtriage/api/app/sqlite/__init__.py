"""Read-only SQLite source viewer: preview, table pages, keyword search and their evidence manifests."""

from __future__ import annotations

from .database import (
    escape_sqlite_like,
    first_sqlite_table_name,
    list_sqlite_tables,
    quote_sqlite_identifier,
    sqlite_basic_sidecar_info,
    sqlite_database_metadata,
    sqlite_preview_value,
    sqlite_sidecar_state_profile,
    sqlite_wal_sidecar_info,
)
from .fts_optimization import (
    build_large_sqlite_fts_report_grade_validation_plan,
    build_large_sqlite_fts_trusted_diff,
    large_sqlite_fts_core_accuracy_gates,
    large_sqlite_fts_diff_value,
    sqlite_fts_functional_profile,
    sqlite_fts_optimization_manifest,
    sqlite_fts_optimization_metadata,
    sqlite_preview_query_plan_profile,
)
from .keyword_search import SQLITE_SEARCH_TABLE_SECONDS, search_sqlite_file
from .preview import (
    SQLITE_VIEWER_COUNT_SECONDS,
    build_sqlite_preview,
    build_sqlite_preview_manifest,
    build_sqlite_table_profiles,
    preview_sqlite_table,
    sqlite_table_page_profile,
)
from .report_grade import (
    build_sqlite_viewer_report_grade_validation_plan,
    build_sqlite_viewer_trusted_diff,
    sqlite_viewer_core_accuracy_gates,
)
from .row_locator import (
    sqlite_primary_key_values,
    sqlite_row_review_note_citation,
    sqlite_row_source_viewer_locator,
    sqlite_table_query_core,
    sqlite_table_query_hash,
)
from .table_page import build_sqlite_table_page, build_sqlite_table_page_manifest
from .viewer_snapshot import SQLITE_VIEWER_BUDGET_SECONDS, _sqlite_interrupted

__all__ = [
    "SQLITE_SEARCH_TABLE_SECONDS",
    "SQLITE_VIEWER_BUDGET_SECONDS",
    "SQLITE_VIEWER_COUNT_SECONDS",
    "_sqlite_interrupted",
    "build_large_sqlite_fts_report_grade_validation_plan",
    "build_large_sqlite_fts_trusted_diff",
    "build_sqlite_preview",
    "build_sqlite_preview_manifest",
    "build_sqlite_table_page",
    "build_sqlite_table_page_manifest",
    "build_sqlite_table_profiles",
    "build_sqlite_viewer_report_grade_validation_plan",
    "build_sqlite_viewer_trusted_diff",
    "escape_sqlite_like",
    "first_sqlite_table_name",
    "large_sqlite_fts_core_accuracy_gates",
    "large_sqlite_fts_diff_value",
    "list_sqlite_tables",
    "preview_sqlite_table",
    "quote_sqlite_identifier",
    "search_sqlite_file",
    "sqlite_basic_sidecar_info",
    "sqlite_database_metadata",
    "sqlite_fts_functional_profile",
    "sqlite_fts_optimization_manifest",
    "sqlite_fts_optimization_metadata",
    "sqlite_preview_query_plan_profile",
    "sqlite_preview_value",
    "sqlite_primary_key_values",
    "sqlite_row_review_note_citation",
    "sqlite_row_source_viewer_locator",
    "sqlite_sidecar_state_profile",
    "sqlite_table_page_profile",
    "sqlite_table_query_core",
    "sqlite_table_query_hash",
    "sqlite_viewer_core_accuracy_gates",
    "sqlite_wal_sidecar_info",
]
