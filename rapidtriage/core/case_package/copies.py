"""Which files below the folder of a run are copies of evidence, and which are results.

WHY: evidence: the examiner can leave the copies out of a case file, for example when the person who gets it must not have the files.
So the list names the results. A place that is not in it counts as one for copies: it stays behind and is told, and is not sent without a word."""

from __future__ import annotations

import re

from ..e01_lazy import (
    FILLED_FILE_NAME,
    PLAN_FILE_NAME,
    SERVER_LOG_NAME,
    STATS_FILE_NAME,
    UNREAD_FILE_NAME,
)
from ..extract import DEFAULT_EXTRACT_MANIFEST_NAME
from ..extraction_failures.deleted_listing import DELETED_FILE_LOG_NAME
from ..extraction_failures.existing_listing import EXISTING_FILE_LOG_NAME
from ..extraction_failures.fat_listing import FAT_ENTRY_LOG_NAME
from ..extraction_failures.stage_files import (
    ADS_MAP_NAME,
    E01_STAGE_STATUS_NAME,
    EXTRACTION_FAILURES_NAME,
    EXTRACTION_INODE_MAP_NAME,
    FLS_LISTING_NAME,
    GAP_RECOVERY_SUMMARY_NAME,
    LONG_PATH_MAP_NAME,
    RAW_IMAGE_STAGE_STATUS_NAME,
    SYSTEM_DIR_NAME,
    TSK_RECOVER_STDERR_LOG_NAME,
    ZERO_BYTE_LISTING_NAME,
)
from ..extraction_failures.stored_times import FAT_TIMES_NAME
from ..files import MOBILE_INNER_DIR_NAME, MOBILE_INNER_INDEX_NAME
from ..files.output_dirs import MOBILE_INNER_MARKER_NAME
from ..selection_export import LIST_NAME
from .contents import one_spelling

_RESULT_FOLDERS = frozenset({
    "artifacts", "search", "report", "validation-diffs", "rapidtriage-known-good-feeds", "rapidtriage-case-report-history", "rapidtriage-reviewer-bundle",
    "rapidtriage-reviewer-bundle-history", "rapidtriage-artifact-export-history",
})
_IMAGE_FOLDERS = ("_e01", "_disk_image", "_archive_image", "_virtual_disk", "_virtual_disk/raw-extract")
# WHY: evidence: the catalog of an image is not here, because it holds the first 4 KB of every file.
_IMAGE_RECORDS = (
    E01_STAGE_STATUS_NAME, RAW_IMAGE_STAGE_STATUS_NAME, ADS_MAP_NAME, LONG_PATH_MAP_NAME, ZERO_BYTE_LISTING_NAME, EXTRACTION_FAILURES_NAME,
    EXTRACTION_INODE_MAP_NAME, FLS_LISTING_NAME, GAP_RECOVERY_SUMMARY_NAME, FAT_TIMES_NAME, TSK_RECOVER_STDERR_LOG_NAME,
    PLAN_FILE_NAME, STATS_FILE_NAME, SERVER_LOG_NAME, FILLED_FILE_NAME, UNREAD_FILE_NAME,
    *(f"{SYSTEM_DIR_NAME}/{name}" for name in (DELETED_FILE_LOG_NAME, EXISTING_FILE_LOG_NAME, FAT_ENTRY_LOG_NAME)),
)  # fmt: skip
_RECORDS = frozenset(one_spelling(name) for name in (
    *(f"{folder}/{name}" for folder in _IMAGE_FOLDERS for name in _IMAGE_RECORDS),
    f"{MOBILE_INNER_DIR_NAME}/{MOBILE_INNER_INDEX_NAME}", f"{MOBILE_INNER_DIR_NAME}/{MOBILE_INNER_MARKER_NAME}",
))
_MANIFEST = re.escape(one_spelling(DEFAULT_EXTRACT_MANIFEST_NAME))
_RECORD_PLACES = re.compile(
    rf"(?:docs|files)-extract(?:-previous-[0-9]+)?/{_MANIFEST}|extract/[^/]+\.audit\.json|extract/[^/]+/{_MANIFEST}"
    rf"|extract/selection-[^/]+/{re.escape(LIST_NAME)}\.(?:xlsx|csv|html|json)|analyses/[^/]+(?:/[^/]+)?|carving/[^/]+"
)
_COPY_FOLDERS = re.compile(
    r"(?:_e01|_disk_image|_archive_image|_virtual_disk|docs-extract|files-extract)(?:-previous-[0-9]+)?|extract|analyses|carving|thumbs"
    rf"|{re.escape(one_spelling(MOBILE_INNER_DIR_NAME))}"
)


def is_evidence_copy(inside: str) -> bool:
    """Whether the file at this path below the folder of a run is, or may be, a copy of evidence."""
    name = one_spelling(inside)
    folder, below, _ = name.partition("/")
    return bool(below) and folder not in _RESULT_FOLDERS and name not in _RECORDS and not _RECORD_PLACES.fullmatch(name)


def unknown_folder(inside: str) -> str:
    """The first folder of the path when the program does not know what it keeps there, or an empty text."""
    folder, below, _ = inside.partition("/")
    return folder if below and one_spelling(folder) not in _RESULT_FOLDERS and not _COPY_FOLDERS.fullmatch(one_spelling(folder)) else ""
