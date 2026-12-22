"""Source reader limits, messages and error type."""

from __future__ import annotations

SOURCE_READ_PROFILE_VERSION = "source-read-v1"
DEFAULT_MAX_TEXT_CHARS = 20_000
DEFAULT_MAX_HEX_BYTES = 1024
DEFAULT_SQLITE_ROW_LIMIT = 50
MAX_SOURCE_READ_TEXT_CHARS = 2_000_000
MAX_SOURCE_READ_HEX_BYTES = 1_048_576
MAX_SQLITE_ROW_LIMIT = 500
MAX_ARCHIVED_SOURCE_ENTRY_BYTES = 16 * 1024 * 1024
DEFAULT_SOURCE_SEARCH_BYTES = 2_000_000
MAX_SOURCE_SEARCH_BYTES = 64 * 1024 * 1024
# WHY: a ZIP member has the MS-DOS wall clock of the PC that wrote it (APPNOTE 4.4.6), without a zone.
ZIP_DOS_TIMEZONE = "local-unknown"
ARCHIVED_SOURCE_SEPARATOR = "::"
AMBIGUOUS_ENTRY_MESSAGE = "이름이 일치하는 ZIP 항목이 여러 개여서 원본을 특정할 수 없습니다"


class SourceReadError(ValueError):
    """Raised when a source file cannot be safely read from a completed run."""
