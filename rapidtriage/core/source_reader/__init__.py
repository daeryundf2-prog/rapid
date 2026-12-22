"""Bounded, read-only previews and searches of one evidence source."""

from __future__ import annotations

from .citation import build_source_locator
from .constants import (
    AMBIGUOUS_ENTRY_MESSAGE,
    ARCHIVED_SOURCE_SEPARATOR,
    ZIP_DOS_TIMEZONE,
    SourceReadError,
)
from .locate import find_zip_entry, parse_archived_source_request, zip_info_modified_at
from .previews import build_archived_source_preview
from .read import render_source_read_text, run_source_read
from .search import run_source_search, search_sqlite_source
from .sqlite_tables import build_sqlite_table_preview
from .values import is_probably_binary, is_probably_binary_bytes

__all__ = [
    "AMBIGUOUS_ENTRY_MESSAGE",
    "ARCHIVED_SOURCE_SEPARATOR",
    "ZIP_DOS_TIMEZONE",
    "SourceReadError",
    "build_archived_source_preview",
    "build_source_locator",
    "build_sqlite_table_preview",
    "find_zip_entry",
    "is_probably_binary",
    "is_probably_binary_bytes",
    "parse_archived_source_request",
    "render_source_read_text",
    "run_source_read",
    "run_source_search",
    "search_sqlite_source",
    "zip_info_modified_at",
]
