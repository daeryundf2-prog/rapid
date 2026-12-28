"""Native E01/Ex01 and raw image extraction (no external tools).

Used as a fallback when ewfmount/Sleuth Kit are unavailable. Reads EWF
segment sets directly through pyewf and raw images as files, parses MBR/GPT
partition tables natively, and recovers NTFS files with the
``rapid_extract_native`` extension and FAT12/16/32, exFAT, UDF and ISO 9660 files with
``fat_extraction``. dissect.ntfs (AGPL-3.0, the separate ``native-e01-reference``
extra) is an optional reference and fallback engine; nothing here needs it.

This is an engineering-grade path: emitted provenance marks results
``python-native-ewf`` so downstream records keep the distinction between
trusted-tool extraction (ewfmount/tsk_recover) and native decode.
"""

from __future__ import annotations

from .extraction import (
    DISC_READER_TOOL,
    FAT_READER_TOOL,
    NATIVE_MOUNT_STRATEGY,
    extract_e01_native,
)
from .fat_extraction import (
    DISC_FILESYSTEMS,
    WALKED_FILESYSTEMS,
    fat_extraction_notes,
)
from .limits import (
    MAX_NATIVE_EXTRACT_FILES,
    NATIVE_EXTRACT_FILES_CEILING,
    NATIVE_MAX_EXTRACT_FILES_ENV,
    NATIVE_MIN_FREE_GB_ENV,
    ExtractSpaceGuard,
    native_extract_file_limit,
    native_extract_file_limit_override,
)
from .media import (
    NTFS,
    DamagedImageError,
    EwfSectorReader,
    NativeImageError,
    RawMediaHandle,
    native_e01_available,
    native_e01_status,
    ntfs_engine_choice,
    ntfs_engine_label,
    open_ewf_segments,
    open_image_media,
    pyewf,
    reference_engine_problem,
)
from .ntfs_deleted import deleted_file_notes
from .ntfs_existing import existing_file_notes
from .ntfs_volume_facts import NtfsVolumeFacts
from .ntfs_walk import (
    ExtractProgress,
    _dump_ntfs_record,
    _recover_priority_paths,
    _sweep_deleted_mft_records,
    _walk_ntfs_dir,
)
from .output_names import DELETED_SWEEP_DIR, _is_windows_device_name, _OutputNames
from .partition_gaps import (
    compute_partition_gaps,
    format_partition_gap_lines,
    partition_gap_facts,
)
from .partitions import (
    GPT_HEADER_SIGNATURE,
    default_native_partition,
    dump_boot_sector,
    identify_partition_filesystems,
    locate_ntfs_partition,
    native_partition_table,
    partition_at,
)

__all__ = [
    "DELETED_SWEEP_DIR",
    "DISC_FILESYSTEMS",
    "DISC_READER_TOOL",
    "FAT_READER_TOOL",
    "GPT_HEADER_SIGNATURE",
    "MAX_NATIVE_EXTRACT_FILES",
    "NATIVE_EXTRACT_FILES_CEILING",
    "NATIVE_MAX_EXTRACT_FILES_ENV",
    "NATIVE_MIN_FREE_GB_ENV",
    "NATIVE_MOUNT_STRATEGY",
    "NTFS",
    "WALKED_FILESYSTEMS",
    "DamagedImageError",
    "EwfSectorReader",
    "ExtractProgress",
    "ExtractSpaceGuard",
    "NativeImageError",
    "NtfsVolumeFacts",
    "RawMediaHandle",
    "_OutputNames",
    "_dump_ntfs_record",
    "_is_windows_device_name",
    "_recover_priority_paths",
    "_sweep_deleted_mft_records",
    "_walk_ntfs_dir",
    "compute_partition_gaps",
    "default_native_partition",
    "deleted_file_notes",
    "dump_boot_sector",
    "existing_file_notes",
    "extract_e01_native",
    "fat_extraction_notes",
    "format_partition_gap_lines",
    "identify_partition_filesystems",
    "locate_ntfs_partition",
    "native_e01_available",
    "native_e01_status",
    "native_extract_file_limit",
    "native_extract_file_limit_override",
    "native_partition_table",
    "ntfs_engine_choice",
    "ntfs_engine_label",
    "open_ewf_segments",
    "open_image_media",
    "partition_at",
    "partition_gap_facts",
    "pyewf",
    "reference_engine_problem",
]
