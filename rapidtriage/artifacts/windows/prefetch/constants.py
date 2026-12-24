"""Prefetch parser limits, layouts and readiness wording."""

from __future__ import annotations

PREFETCH_ROOT = ("Windows", "Prefetch")
PROVIDER_NAME = "windows-prefetch"
PARSER_VERSION = "prefetch-inventory-v11"
QC_PREP_PREFETCH_ITEM = 31
QC_PREP_PREFETCH_GOAL = (
    "Deepen Prefetch version 17/23/26/30/31 support, compressed PF handling, "
    "volume/file metrics, and trace-chain evidence."
)
QC_PREP_PREFETCH_CONTRACT = {
    "item_number": QC_PREP_PREFETCH_ITEM,
    "goal": QC_PREP_PREFETCH_GOAL,
    "implemented_outputs": [
        "version-specific common-header profile for versions 17, 23, 26, 30, and observed 31",
        "pure-Python MAM (XPRESS Huffman) decompression bounded at 16 MB on every host",
        "version-aware section bounds profile for file metrics, trace chains, filename strings, and volume locators",
        "bounded referenced-path, volume-device, and file-reference candidate pivots",
        "execution-depth manifest with source hash, offsets, validation checks, and report blockers",
    ],
    "commercial_blockers": [
        "PECmd/known-answer cross-version corpus diff evidence",
    ],
}
MAX_PREFETCH_SCAN_BYTES = 1024 * 1024
# Per-record list caps (run-pipeline-mitigations §7 I12). Lists longer than
# the cap are cut and marked ``<key>_truncated: true`` / ``<key>_total: n``.
# referenced_paths stays at 200 (within the ≤256 contract); the per-file
# file_reference_candidates list is capped at 64 entries.
MAX_REFERENCED_PATHS = 200
MAX_CANDIDATES = 200
MAX_FILE_REFERENCE_CANDIDATES = 64
MAX_REASONABLE_RUN_COUNT = 1_000_000
# ``referenced_files`` (decoded file-metrics entries) on the prefetch-file row.
MAX_REFERENCED_FILES = 1000
# Volume information: a real file has a handful of volumes and a few hundred directories each
# (largest on the reviewed BSH subset: 286); 4,096 strings per volume leaves wide headroom.
MAX_PREFETCH_VOLUMES = 64
# Total MAM (XPRESS Huffman) output one provider run may decode; see ``MamRunBudget``.
MAM_RUN_OUTPUT_BUDGET = 256 * 1024 * 1024
# A ``.pf`` larger than this is not parsed (row ``prefetch-invalid-content`` / ``size-exceeded``).
MAX_PREFETCH_FILE_BYTES = 64 * 1024 * 1024
# Reference rows (``prefetch-referenced-file``) one ``.pf`` may emit; the rest is disclosed.
MAX_PREFETCH_REFERENCE_ROWS = 65_536
MAX_PREFETCH_DIRECTORY_STRINGS = 4_096
MAM_ALGORITHM_XPRESS_HUFFMAN = 4
# WHY: format: trace-chain entries have 12 bytes up to Windows 8.1 (v17/v23/v26) and 8 bytes since Windows 10
# (https://github.com/libyal/libscca, documentation of the Prefetch file format).
PREFETCH_TRACE_CHAIN_ENTRY_SIZE = {17: 12, 23: 12, 26: 12, 30: 8, 31: 8}
PREFETCH_VERSION_LAYOUTS = {
    17: {
        "layout_name": "windows-xp-2003",
        "windows_family": "Windows XP/Server 2003",
        "run_count_offset": 0x90,
        "last_run_time_offset": 0x78,
        "last_run_time_slots": 1,
    },
    23: {
        "layout_name": "windows-vista-7",
        "windows_family": "Windows Vista/7",
        "run_count_offset": 0x98,
        "last_run_time_offset": 0x80,
        "last_run_time_slots": 1,
    },
    26: {
        "layout_name": "windows-8-8.1",
        "windows_family": "Windows 8/8.1",
        "run_count_offset": 0xD0,
        "last_run_time_offset": 0x80,
        "last_run_time_slots": 8,
    },
    30: {
        "layout_name": "windows-10",
        "windows_family": "Windows 10",
        "run_count_offset": 0xD0,
        "last_run_time_offset": 0x80,
        "last_run_time_slots": 8,
    },
    31: {
        "layout_name": "windows-11-observed",
        "windows_family": "Windows 11 observed layouts",
        "run_count_offset": 0xD0,
        "last_run_time_offset": 0x80,
        "last_run_time_slots": 8,
    },
}
PREFETCH_SECTION_FIELD_OFFSETS = {
    "file_metrics_array": {"offset": 0x54, "count": 0x58},
    "trace_chains": {"offset": 0x5C, "count": 0x60},
    "filename_strings": {"offset": 0x64, "size": 0x68},
    "volume_information": {"offset": 0x6C, "count": 0x70, "size": 0x74},
}
PREFETCH_SECTION_ENTRY_SIZE_HINTS = {
    "file_metrics_array": {17: 20, 23: 32, 26: 32, 30: 32, 31: 32},
    "trace_chains": PREFETCH_TRACE_CHAIN_ENTRY_SIZE,
}
PREFETCH_COMMERCIAL_BLOCKERS = [
    "Full file metrics array decoding (load-order paths, MFT references) is native but not yet diffed against a PECmd known-answer corpus.",
    "Volume information (device path, serial, creation time, directory strings) is decoded natively but not yet corpus-validated.",
    "Trace chains are counted and bounds-checked only (entries are not interpreted); file information layouts are validated only for the observed v17/23/26/30/31 variants.",
    "Known-answer corpus validation across malformed, compressed, and cross-version Prefetch files is incomplete.",
]
PREFETCH_NATIVE_CAPABILITIES = {
    "scca_signature_validation": True,
    "compressed_prefetch_detection": True,
    "compressed_prefetch_decompression": True,
    "compressed_prefetch_decompression_platform": "pure-python-any-host",
    "common_header_version_offsets": True,
    "section_locator_bounds_profile": True,
    "run_count_and_last_run_times": True,
    "bounded_referenced_path_pivots": True,
    "volume_candidate_pivots": True,
    "full_file_metrics_array_decode": True,
    "mft_file_reference_decode": True,
    "authoritative_volume_table_decode": True,
    "trace_chain_count_decode": True,
    "trace_chain_decode": False,
    "cross_version_known_answer_corpus": False,
}
PREFETCH_REPORT_GRADE_BLOCKERS = [
    "trace-chain-entry-interpretation-not-implemented",
    "known-answer-prefetch-corpus-required",
    "prefetch-trusted-parser-diff-required",
]
PREFETCH_TRUSTED_TOOLS = {"pecmd", "winprefetchview", "velociraptor", "prefetchparser"}


EXECUTABLE_SUFFIXES = (".exe", ".com", ".scr")


# File-information layouts. Version 30/31 has two observed variants that are
# told apart by the file metrics array offset (= end of file information):
#   0x130 (file information 224 bytes): run count at 0xD0
#   0x128 / 0x12C (212/216 bytes):      run count at 0xC8
# Both keep the eight last-run FILETIMEs at 0x80.
PREFETCH_V30_RUN_COUNT_BY_METRICS_OFFSET = {0x128: 0xC8, 0x12C: 0xC8, 0x130: 0xD0}
PREFETCH_FILE_METRICS_ENTRY_SIZE = {17: 20, 23: 32, 26: 32, 30: 32, 31: 32}
PREFETCH_VOLUME_ENTRY_SIZE = {17: 40, 23: 104, 26: 104, 30: 96, 31: 96}
PREFETCH_HEADER_NAME_CHARS = 29  # 60-byte UTF-16 field: 29 characters + NUL
# The 84-byte file header, then the version's file information section (which holds the run
# times and run count): v17 68 bytes, v23 156 bytes, v26 224 bytes, v30/31 212..224 bytes.
PREFETCH_HEADER_SIZE = 0x54
PREFETCH_FILE_INFORMATION_END = {17: 0x98, 23: 0xF0, 26: 0x130, 30: 0x130, 31: 0x130}
