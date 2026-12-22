"""SQLite file-format sizes, preview limits and shared value types."""

from __future__ import annotations

from dataclasses import dataclass

SQLITE_WAL_PREVIEW_VERSION = "sqlite-wal-recovery-mvp-preview-v1"
SQLITE_WAL_HEADER_SIZE = 32
SQLITE_WAL_FRAME_HEADER_SIZE = 24
SQLITE_DATABASE_HEADER_SIZE = 100
# WHY: the magic names the byte order of the checksum words, https://www.sqlite.org/fileformat2.html#walformat (4.1, 4.2).
SQLITE_WAL_MAGIC_VALUES = {0x377F0682: "little-endian", 0x377F0683: "big-endian"}
SQLITE_BTREE_PAGE_TYPES = {
    0x02: "interior-index-btree-page",
    0x05: "interior-table-btree-page",
    0x0A: "leaf-index-btree-page",
    0x0D: "leaf-table-btree-page",
}
SQLITE_TEXT_ENCODINGS = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}
SQLITE_MAX_FREEBLOCK_PREVIEW = 20
SQLITE_MAX_FREELIST_TRUNK_PREVIEW = 10
SQLITE_MAX_FREELIST_LEAF_PREVIEW = 100
SQLITE_MAX_CELL_PREVIEW = 20
SQLITE_MAX_RECORD_VALUE_PREVIEW_BYTES = 128
SQLITE_MAX_FREEBLOCK_CANDIDATES = 20
SQLITE_TRUSTED_TOOL_PROFILE_VERSION = "sqlite-trusted-tool-comparison-profile-v1"


class SqliteWalPreviewError(ValueError):
    """Raised when SQLite WAL preview input is invalid."""


@dataclass(frozen=True)
class SqliteVarint:
    value: int
    next_offset: int
    size_bytes: int


SQLITE_DELETED_RECORD_ROW_CAP = 20
SQLITE_FREELIST_DELETED_RECORD_PROFILE_VERSION = "sqlite-freelist-deleted-record-scan-v1"
