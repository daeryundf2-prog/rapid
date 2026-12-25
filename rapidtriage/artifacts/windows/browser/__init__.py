"""Windows browser artifacts: history, downloads, storage, cookies and AI transcripts."""

from __future__ import annotations

from .ai_exports import collect_ai_service_export_artifacts
from .ai_storage import extract_ai_conversation_candidates, likely_ai_storage_text
from .ai_transcript_review import (
    ai_transcript_commercial_uplift_evidence,
    ai_transcript_core_accuracy_gates,
)
from .cache_storage import collect_chromium_web_storage_rows, web_storage_value_fields
from .chromium_autofill import chromium_address_rows, chromium_web_data_reader
from .chromium_history import (
    chromium_history_row_reader,
    collect_sqlite_deleted_record_rows,
    extract_chromium_history_and_downloads,
)
from .chromium_profile import (
    CHROMIUM_EXTENSION_LOCATIONS,
    chromium_bookmark_rows,
    chromium_extension_rows,
    snss_parse_navigation,
)
from .constants import CHROMIUM_BROWSER_ROOTS, FIREFOX_PROFILE_ROOT
from .cookies import BROWSER_COOKIE_VALUE_POLICY, chromium_cookie_reader
from .firefox import (
    FIREFOX_VISIT_TYPES,
    collect_firefox_profile_rows,
    extract_firefox_history_and_downloads,
    firefox_file_uri_to_path,
    firefox_places_reader,
)
from .form_values import BROWSER_MASKED_PREVIEW, browser_pii_value
from .profile_records import (
    build_browser_artifacts,
    build_browser_storage_only_artifacts,
)
from .provider import WindowsBrowserArtifactsProvider
from .review import browser_core_accuracy_gates
from .row_records import BrowserRowContext, browser_sqlite_rows
from .timeline import (
    build_browser_history_download_citation_manifest,
    build_unified_browser_timeline,
)
from .trusted_diff import (
    build_ai_transcript_trusted_diff,
    build_browser_secret_trusted_diff,
    build_browser_storage_trusted_diff,
    build_browser_timeline_trusted_diff,
)
from .urls import detect_ai_service, infer_ai_service_from_path
from .values import (
    CHROMIUM_TRANSITION_CORE,
    browser_int,
    chromium_transition_profile,
    sqlite_table_exists,
    webkit_micros_to_iso,
)
from .webcache import collect_webcachev01_artifacts

__all__ = [
    "BROWSER_COOKIE_VALUE_POLICY",
    "BROWSER_MASKED_PREVIEW",
    "CHROMIUM_BROWSER_ROOTS",
    "CHROMIUM_EXTENSION_LOCATIONS",
    "CHROMIUM_TRANSITION_CORE",
    "FIREFOX_PROFILE_ROOT",
    "FIREFOX_VISIT_TYPES",
    "BrowserRowContext",
    "WindowsBrowserArtifactsProvider",
    "ai_transcript_commercial_uplift_evidence",
    "ai_transcript_core_accuracy_gates",
    "browser_core_accuracy_gates",
    "browser_int",
    "browser_pii_value",
    "browser_sqlite_rows",
    "build_ai_transcript_trusted_diff",
    "build_browser_artifacts",
    "build_browser_history_download_citation_manifest",
    "build_browser_secret_trusted_diff",
    "build_browser_storage_only_artifacts",
    "build_browser_storage_trusted_diff",
    "build_browser_timeline_trusted_diff",
    "build_unified_browser_timeline",
    "chromium_address_rows",
    "chromium_bookmark_rows",
    "chromium_cookie_reader",
    "chromium_extension_rows",
    "chromium_history_row_reader",
    "chromium_transition_profile",
    "chromium_web_data_reader",
    "collect_ai_service_export_artifacts",
    "collect_chromium_web_storage_rows",
    "collect_firefox_profile_rows",
    "collect_sqlite_deleted_record_rows",
    "collect_webcachev01_artifacts",
    "detect_ai_service",
    "extract_ai_conversation_candidates",
    "extract_chromium_history_and_downloads",
    "extract_firefox_history_and_downloads",
    "firefox_file_uri_to_path",
    "firefox_places_reader",
    "infer_ai_service_from_path",
    "likely_ai_storage_text",
    "snss_parse_navigation",
    "sqlite_table_exists",
    "web_storage_value_fields",
    "webkit_micros_to_iso",
]
