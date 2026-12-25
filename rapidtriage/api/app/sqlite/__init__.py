"""Read-only SQLite source viewer: preview, table pages, keyword search and their evidence manifests."""

from __future__ import annotations

from .database import sqlite_wal_sidecar_info
from .deleted_rows import build_sqlite_deleted_rows
from .keyword_search import search_sqlite_file
from .preview import build_sqlite_preview
from .row_locator import sqlite_row_review_note_citation
from .table_page import build_sqlite_table_page
from .viewer_snapshot import _sqlite_interrupted

__all__ = [
    "_sqlite_interrupted",
    "build_sqlite_deleted_rows",
    "build_sqlite_preview",
    "build_sqlite_table_page",
    "search_sqlite_file",
    "sqlite_row_review_note_citation",
    "sqlite_wal_sidecar_info",
]
