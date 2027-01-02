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

_EXPORTED_HASHES = "생성된 전자정보.csv"

# WHY: evidence: the examiner chooses where the files of a shadow copy go, also below a folder of results, so the folder alone proves nothing.
_RESULTS = re.compile(
    r"\.?rapidtriage-[^/]+|processing-snapshot\.json|rapidforensic-run-validation-package[^/]*\.json|artifacts/(?:manifest-only/)?rapidtriage-artifacts-[^/]+|search/history\.sqlite(?:-wal|-shm|-journal)?"
    r"|report/[^/]+-case-uco[^/]*|validation-diffs/[^/]+\.(?:json|md|csv|txt)|rapidtriage-known-good-feeds/[0-9a-f]{64}[^/]*"
    r"|rapidtriage-reviewer-bundle/rapidtriage-[^/]+"
    rf"|rapidtriage-(?:case-report|reviewer-bundle|artifact-export)-history/[0-9tz-]+/(?:rapidtriage-reviewer-bundle/)?(?:rapidtriage-[^/]+|{re.escape(one_spelling(_EXPORTED_HASHES))})"
    rf"|{re.escape(one_spelling(_EXPORTED_HASHES))}"
)
_EXPORTS = re.compile(
    rf"extract/selection-[^/]+/{re.escape(LIST_NAME)}\.(?:xlsx|csv|html|json)|rapidtriage-artifacts-records\.parquet"
    r"|(?:rapidtriage-artifact-export-history/[^/]+/)?rapidtriage-artifact-export\.(?:xlsx|csv|json|zip)"
)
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
    rf"|extract/selection-[^/]+/{re.escape(LIST_NAME)}\.(?:xlsx|csv|html|json)|analyses/(?!evidence/)[^/]+(?:/[^/]+)?|analyses/[^/]+/ntfs/rapidtriage-ntfs-meta\.json|carving/rapidtriage-[^/]+"
)
_RESULT_FOLDERS = frozenset({
    "artifacts", "search", "report", "validation-diffs", "rapidtriage-known-good-feeds", "rapidtriage-reviewer-bundle", "rapidtriage-case-report-history",
    "rapidtriage-reviewer-bundle-history", "rapidtriage-artifact-export-history",
})
_COPY_FOLDERS = re.compile(
    r"(?:_e01|_disk_image|_archive_image|_virtual_disk|docs-extract|files-extract)(?:-previous-[0-9]+)?|extract|analyses|carving|thumbs"
    rf"|{re.escape(one_spelling(MOBILE_INNER_DIR_NAME))}"
)


def is_evidence_copy(inside: str) -> bool:
    """Whether the file at this path below the folder of a run is, or may be, a copy of evidence."""
    name = one_spelling(inside)
    return not _RESULTS.fullmatch(name) and name not in _RECORDS and not _RECORD_PLACES.fullmatch(name)


def unknown_place(inside: str) -> str:
    """What the examiner is told of a copy that is where the program keeps none: its name or its folder; else an empty text."""
    first, *below = inside.split("/")
    if one_spelling(inside).startswith("analyses/evidence/"):
        return "analyses/evidence"
    if below and _COPY_FOLDERS.fullmatch(one_spelling(first)):
        return ""
    return "/".join((first, *below[:1])) if one_spelling(first) in _RESULT_FOLDERS else first


def is_export_of_rows(inside: str) -> bool:
    """Whether the file is an export whose rows hold what the records hold, in a format or with a hash list that is not written again."""
    return bool(_EXPORTS.fullmatch(one_spelling(inside)))
