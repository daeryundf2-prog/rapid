"""Parser identity, regf layout constants, scan limits and reader capabilities."""

from __future__ import annotations

PARSER_VERSION = "registry-native-walk-v14"
PROVIDER_NAME = "windows-registry"
REGISTRY_HIVE_SIGNATURE = b"regf"
REGISTRY_HBIN_SIGNATURE = b"hbin"
MAX_HIVE_STRING_SCAN_BYTES = 8 * 1024 * 1024
MAX_HIVE_STRINGS = 250
MAX_HIVE_CELL_SCAN_BYTES = 16 * 1024 * 1024
MAX_HIVE_CELL_RECORDS = 500
MAX_HIVE_CELL_SIZE = 1024 * 1024
# WHY: evidence: COMPONENTS holds servicing data only, yet nearly all deleted cells of a PC; one cell gives two rows.
MAX_COMPONENTS_RECOVERY_CELLS = 10_000
HIVE_BIN_BASE_OFFSET = 4096
HIVE_BIN_HEADER_SIZE = 32
REGISTRY_NATIVE_CAPABILITIES = {
    "regf_header": True,
    "hbin_cell_walk": True,
    "nk_key_cell_decode": True,
    "vk_value_cell_decode": True,
    "parent_chain_path_reconstruction": True,
    "subkey_list_linking": True,
    "value_list_linking": True,
    "deleted_free_cell_candidate_labeling": True,
    "inline_value_preview": True,
    "full_native_tree_walk": True,
    "big_data_value_decode": True,
    "key_comp_name_flag_decode": True,
    "semantic_system_ntuser_software_plugins": True,
    "transaction_log_newer_sequence_disclosure": True,
    "transaction_log_replay": False,
    "security_descriptor_decode": False,
    "full_binary_value_decode": False,
    "deleted_cell_report_grade_validation": False,
}
REGISTRY_REPORT_GRADE_BLOCKERS = [
    "registry-key-tree-cross-tool-diff-required",
    "transaction-log-replay-not-implemented",
    "full-binary-value-decoding-not-implemented",
    "registry-deleted-cell-cross-tool-diff-required",
    "deleted-cell-known-answer-corpus-validation-required",
    "registry-security-descriptor-decoding-not-implemented",
]
REGF_BIG_DATA_SEGMENT_SIZE = 16344
REGF_KEY_COMP_NAME = 0x0020
REGF_VALUE_COMP_NAME = 0x0001
REGF_MAX_SUBKEY_LIST_DEPTH = 8
REG_QWORD = 11
