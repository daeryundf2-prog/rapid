"""Parser identity, scan limits, capability flags and report blockers shared by the NTFS collectors."""

from __future__ import annotations

PARSER_VERSION = "windows-filesystem-v14"
PROVIDER_NAME = "windows-filesystem"
NATIVE_SCAN_LIMIT = 16 * 1024 * 1024
MFT_RECORD_SCAN_LIMIT = 5000
USN_RECORD_SCAN_LIMIT = 5000
USN_V4_EXTENT_PREVIEW_LIMIT = 64
NTFS_FILE_ATTRIBUTE_NAMES = {
    0x00000001: "READONLY",
    0x00000002: "HIDDEN",
    0x00000004: "SYSTEM",
    0x00000010: "DIRECTORY",
    0x00000020: "ARCHIVE",
    0x00000040: "DEVICE",
    0x00000080: "NORMAL",
    0x00000100: "TEMPORARY",
    0x00000200: "SPARSE_FILE",
    0x00000400: "REPARSE_POINT",
    0x00000800: "COMPRESSED",
    0x00001000: "OFFLINE",
    0x00002000: "NOT_CONTENT_INDEXED",
    0x00004000: "ENCRYPTED",
    0x00008000: "INTEGRITY_STREAM",
    0x00010000: "VIRTUAL",
    0x00020000: "NO_SCRUB_DATA",
    0x00040000: "RECALL_ON_OPEN",
    0x00080000: "PINNED",
    0x00100000: "UNPINNED",
    0x00400000: "RECALL_ON_DATA_ACCESS",
    # WHY: Record format: $FILE_NAME marks a directory (it has an $I30 index) and a view index here, not in bit 0x10.
    0x10000000: "DIRECTORY",
    0x20000000: "INDEX_VIEW",
}
NTFS_FILESYSTEM_CAPABILITIES = {
    "mft_export_import": True,
    "mft_native_file_record_scan": True,
    "mft_update_sequence_validation": True,
    "mft_standard_information_decode": True,
    "mft_file_name_attribute_decode": True,
    "mft_bounded_parent_path_cache": True,
    "mft_resident_data_hash": True,
    "mft_nonresident_runlist_preview": True,
    "usn_export_import": True,
    "usn_native_v2_v3_record_decode": True,
    "usn_native_v4_extent_record_decode": True,
    "usn_reason_flag_decode": True,
    "usn_large_record_detection": True,
    "mft_attribute_list_resolution": False,
    "mft_full_nonresident_runlist_decode": False,
    "usn_full_journal_replay": False,
    "full_volume_path_reconstruction": False,
}
MFT_REPORT_GRADE_BLOCKERS = [
    "bounded-native-mft-scan-not-full-volume-validated",
    "attribute-list-extension-record-resolution-not-implemented",
    "nonresident-data-run-decoding-not-report-grade-validated",
    "mft-trusted-record-diff-required",
]
USN_REPORT_GRADE_BLOCKERS = [
    "bounded-native-usn-scan-not-full-journal-validated",
    "full-usn-replay-correlation-not-implemented",
    "large-corpus-pagination-validation-required",
    "usn-trusted-timeline-diff-required",
]
QC_PREP_NTFS_ITEM_NUMBERS = {
    "mft": 27,
    "usn": 28,
}
