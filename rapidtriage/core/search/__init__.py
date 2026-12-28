"""Unified search over the outputs of a completed run."""

from __future__ import annotations

from .filters import filter_matches
from .known_good_files import KnownGoodFiles
from .matching import (
    build_keyword_match_plan,
    build_search_match_metadata,
    match_keywords,
    normalize_keywords,
)
from .outputs import (
    SearchError,
    compact_json_preview,
    load_run_summary,
)
from .review_evidence import search_core_accuracy_gates
from .sources import (
    IMAGE_EXTS,
    MatchLimit,
    normalize_document_extraction_error,
    search_docs,
    search_ocr,
)
from .unified import run_unified_search

__all__ = [
    "IMAGE_EXTS",
    "KnownGoodFiles",
    "MatchLimit",
    "SearchError",
    "build_keyword_match_plan",
    "build_search_match_metadata",
    "compact_json_preview",
    "filter_matches",
    "load_run_summary",
    "match_keywords",
    "normalize_document_extraction_error",
    "normalize_keywords",
    "run_unified_search",
    "search_core_accuracy_gates",
    "search_docs",
    "search_ocr",
]
