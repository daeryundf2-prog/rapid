"""Bounded, read-only previews and searches of one evidence source."""

from __future__ import annotations

from ..zip_members import SourceReadError
from .citation import build_source_locator
from .locate import parse_archived_source_request
from .previews import build_archived_source_preview
from .read import render_source_read_text, run_source_read
from .search import run_source_search, search_sqlite_source
from .sqlite_tables import build_sqlite_table_preview
from .values import is_probably_binary, is_probably_binary_bytes

__all__ = [
    "SourceReadError",
    "build_archived_source_preview",
    "build_source_locator",
    "build_sqlite_table_preview",
    "is_probably_binary",
    "is_probably_binary_bytes",
    "parse_archived_source_request",
    "render_source_read_text",
    "run_source_read",
    "run_source_search",
    "search_sqlite_source",
]
