"""Run-scoped directory listings and one-open signature/hash reads."""

from __future__ import annotations

import os
import sys

from .checked_read import (
    HEAD_BYTES,
    ChangedDuringCollectionError,
    _open_nofollow,
    _scan_file,
    check_version,
    checked_open,
    native_file_handle,
)
from .image_sources import (
    e01_image_sources,
    register_e01_image_source,
    restore_e01_image_sources,
)
from .index import (
    DUPLICATE_HASH_LIMIT,
    FINGERPRINT_FILE_LIMIT,
    FINGERPRINT_HASH_LIMIT,
    CatalogHead,
    CollectionIndex,
)
from .listing import Entry, _code, _list_dir, _os_error
from .lookup import (
    _HeadFirstReader,
    catalog_only_bytes,
    collection_error_for,
    collection_errors,
    document_walk,
    head_first_stream,
    index_for,
    indexed_hashes,
    indexed_stat,
    magic_head,
    note_changed,
    open_content,
    present,
    publish,
    read_current_head,
    read_expectation,
    read_head,
    remove,
    scandir,
    scratch_directory,
    snapshot_scratch_directory,
    validate_content,
)

__all__ = [
    "DUPLICATE_HASH_LIMIT",
    "FINGERPRINT_FILE_LIMIT",
    "FINGERPRINT_HASH_LIMIT",
    "HEAD_BYTES",
    "CatalogHead",
    "ChangedDuringCollectionError",
    "CollectionIndex",
    "Entry",
    "_HeadFirstReader",
    "_code",
    "_list_dir",
    "_open_nofollow",
    "_os_error",
    "_scan_file",
    "catalog_only_bytes",
    "check_version",
    "checked_open",
    "collection_error_for",
    "collection_errors",
    "document_walk",
    "e01_image_sources",
    "head_first_stream",
    "index_for",
    "indexed_hashes",
    "indexed_stat",
    "magic_head",
    "native_file_handle",
    "note_changed",
    "open_content",
    "os",
    "present",
    "publish",
    "read_current_head",
    "read_expectation",
    "read_head",
    "register_e01_image_source",
    "remove",
    "restore_e01_image_sources",
    "scandir",
    "scratch_directory",
    "snapshot_scratch_directory",
    "sys",
    "validate_content",
]
