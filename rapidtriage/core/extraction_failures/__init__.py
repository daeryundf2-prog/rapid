"""Extraction coverage-gap recovery for Sleuth Kit ``tsk_recover`` runs.

``tsk_recover`` (Sleuth Kit 4.15 win32) leaves three classes of allocated
NTFS content out of its output tree:

* files whose extraction path reaches Windows ``MAX_PATH`` (the win32 build
  calls ``CreateFileW`` without the ``\\\\?\\`` prefix, logs
  ``Error Creating File (...)`` and moves on) - real content loss;
* zero-byte ``$DATA`` files - no content, but existence and timestamps are
  evidence;
* alternate data streams (``name:stream``) such as ``Zone.Identifier``.

This module parses the full ``tsk_recover`` stderr log, produces one
``fls -rpl`` listing right after recovery and uses it - trusting inode, attribute
id and ``$DATA`` size, never the printed name - to recover long-path files and
ADS streams with ``icat`` and to list zero-byte files. Results are sidecar files
next to the extraction root so the files index and artifact providers can merge
them without re-walking the image.

Name reliability: TSK win32 prints names in the ANSI code page (cp949 on Korean
Windows). Names are persisted as UTF-8 with ``surrogateescape`` (lossless round
trip of the raw bytes) and a best-effort ``name_hint`` decoded via UTF-8 then the
legacy code page. Characters not representable in that code page are printed by
TSK as ``?`` (an invalid NTFS name character), so a ``?`` in a hint marks a lossy
name.
"""

from __future__ import annotations

from .deleted_listing import (
    CONTENT_EMPTY,
    CONTENT_FREE,
    CONTENT_PARTLY_REUSED,
    CONTENT_RESIDENT,
    CONTENT_REUSED,
    CONTENT_UNKNOWN,
    PATH_COMPLETE,
    PATH_PARENT_GONE,
    PATH_PARENT_REUSED,
    PATH_UNNAMED,
    SOURCE_MFT,
    DeletedListing,
    is_extraction_root,
    load_deleted_listing,
)
from .existing_listing import ExistingListing, open_existing_listing
from .fat_listing import (
    CONTENT_LOST_STATUSES,
    FAT_ENTRY_SOURCE_ID,
    STATUS_ALLOCATED,
    STATUS_EARLIER_STATE,
    fat_entry_times,
    has_wall_clock,
    iter_fat_entries,
    load_fat_listing,
)
from .fls_listing import (
    FlsEntry,
    classify_listing_entry,
    iter_fls_listing,
    parse_fls_line,
    parse_fls_listing_bytes,
)
from .incomplete_copies import incomplete_copy_summary
from .listing_match import (
    ExtractedFile,
    iter_extracted_files,
    match_extracted_to_listing,
)
from .recovery import (
    PrefixSet,
    StreamRunner,
    build_zero_byte_listing,
    default_stream_runner,
    gap_recovery_enabled,
    gap_recovery_workers,
    record_tsk_recover_stderr,
    recover_ads_streams,
    recover_long_path_files,
    run_extraction_gap_recovery,
    select_long_path_targets,
    text_runner_stream_adapter,
)
from .sidecars import (
    SidecarFile,
    extraction_stage_for_root,
    has_unrestored_times,
    is_extracted_copy,
    iso_to_epoch,
    iter_extraction_sidecar_files,
    iter_recovered_ads_rows,
    load_extraction_inode_index,
    load_incomplete_copy_index,
)
from .stage_files import (
    ADS_MAP_NAME,
    ADS_SOURCE_ID,
    DELETED_SWEEP_DIR,
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
    E01_STAGE_STATUS_NAME,
    EXTRACTION_FAILURES_NAME,
    FLS_LISTING_NAME,
    LONG_PATH_MAP_NAME,
    LONG_PATH_SOURCE_ID,
    NATIVE_ADS_SOURCE_ID,
    TSK_RECOVER_STDERR_LOG_NAME,
    ZERO_BYTE_LISTING_NAME,
    ZERO_BYTE_SOURCE_ID,
    extended_length_path,
    normalize_relative_key,
)
from .stored_times import stored_listing_times, write_fat_times
from .tsk_stderr import parse_tsk_recover_stderr

__all__ = [
    "ADS_MAP_NAME",
    "ADS_SOURCE_ID",
    "CONTENT_EMPTY",
    "CONTENT_FREE",
    "CONTENT_LOST_STATUSES",
    "CONTENT_PARTLY_REUSED",
    "CONTENT_RESIDENT",
    "CONTENT_REUSED",
    "CONTENT_UNKNOWN",
    "DELETED_SWEEP_DIR",
    "E01_EXTRACT_DIR_NAME",
    "E01_LEGACY_EXTRACT_DIR_NAMES",
    "E01_STAGE_STATUS_NAME",
    "EXTRACTION_FAILURES_NAME",
    "FAT_ENTRY_SOURCE_ID",
    "FLS_LISTING_NAME",
    "LONG_PATH_MAP_NAME",
    "LONG_PATH_SOURCE_ID",
    "NATIVE_ADS_SOURCE_ID",
    "PATH_COMPLETE",
    "PATH_PARENT_GONE",
    "PATH_PARENT_REUSED",
    "PATH_UNNAMED",
    "SOURCE_MFT",
    "STATUS_ALLOCATED",
    "STATUS_EARLIER_STATE",
    "TSK_RECOVER_STDERR_LOG_NAME",
    "ZERO_BYTE_LISTING_NAME",
    "ZERO_BYTE_SOURCE_ID",
    "DeletedListing",
    "ExistingListing",
    "ExtractedFile",
    "FlsEntry",
    "PrefixSet",
    "SidecarFile",
    "StreamRunner",
    "build_zero_byte_listing",
    "classify_listing_entry",
    "default_stream_runner",
    "extended_length_path",
    "extraction_stage_for_root",
    "fat_entry_times",
    "gap_recovery_enabled",
    "gap_recovery_workers",
    "has_unrestored_times",
    "has_wall_clock",
    "incomplete_copy_summary",
    "is_extracted_copy",
    "is_extraction_root",
    "iso_to_epoch",
    "iter_extracted_files",
    "iter_extraction_sidecar_files",
    "iter_fat_entries",
    "iter_fls_listing",
    "iter_recovered_ads_rows",
    "load_deleted_listing",
    "load_extraction_inode_index",
    "load_fat_listing",
    "load_incomplete_copy_index",
    "match_extracted_to_listing",
    "normalize_relative_key",
    "open_existing_listing",
    "parse_fls_line",
    "parse_fls_listing_bytes",
    "parse_tsk_recover_stderr",
    "record_tsk_recover_stderr",
    "recover_ads_streams",
    "recover_long_path_files",
    "run_extraction_gap_recovery",
    "select_long_path_targets",
    "stored_listing_times",
    "text_runner_stream_adapter",
    "write_fat_times",
]
