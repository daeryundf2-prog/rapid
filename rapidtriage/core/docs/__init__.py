"""Document discovery, text extraction, keyword search and the docs index."""

from __future__ import annotations

from ..json_safe import json_default
from .document_search import (
    build_docs_size_cap_disclosure,
    build_preview,
    run_docs_search,
    scan_document_candidates,
)
from .extraction import extract_document_text, extract_redacted_text, extract_text
from .formats import (
    MAX_EXTRACT_TEXT_BYTES,
    MAX_ZIP_TEXT_MEMBER_COUNT,
    OFFICE_SEARCH_TEXT_KINDS,
    OFFICE_SEARCH_TEXT_VERSION,
    SUPPORTED_DOC_EXTS,
    TEXT_EXTS,
    TextExtractionTooLarge,
)
from .inverted_index import (
    build_docs_index,
    normalize_index_query_terms,
    query_docs_index,
    search_docs_index_payload,
    tokenize_index_terms,
)
from .mail_text import document_text_notice
from .manifest import (
    MANIFEST_COLLECT_MAX_WORKERS,
    build_manifest,
    build_manifest_summary,
    manifest_collect_workers,
    provider_progress_key,
)
from .redaction import redact_document_text
from .result_writer import write_result

__all__ = [
    "MANIFEST_COLLECT_MAX_WORKERS",
    "MAX_EXTRACT_TEXT_BYTES",
    "MAX_ZIP_TEXT_MEMBER_COUNT",
    "OFFICE_SEARCH_TEXT_KINDS",
    "OFFICE_SEARCH_TEXT_VERSION",
    "SUPPORTED_DOC_EXTS",
    "TEXT_EXTS",
    "TextExtractionTooLarge",
    "build_docs_index",
    "build_docs_size_cap_disclosure",
    "build_manifest",
    "build_manifest_summary",
    "build_preview",
    "document_text_notice",
    "extract_document_text",
    "extract_redacted_text",
    "extract_text",
    "json_default",
    "manifest_collect_workers",
    "normalize_index_query_terms",
    "provider_progress_key",
    "query_docs_index",
    "redact_document_text",
    "run_docs_search",
    "scan_document_candidates",
    "search_docs_index_payload",
    "tokenize_index_terms",
    "write_result",
]
