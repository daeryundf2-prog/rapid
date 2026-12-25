"""Parser identity, regf layout constants, and scan limits."""

from __future__ import annotations

PARSER_VERSION = "registry-native-walk-v16"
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
REGF_BIG_DATA_SEGMENT_SIZE = 16344
REGF_KEY_COMP_NAME = 0x0020
REGF_VALUE_COMP_NAME = 0x0001
REGF_MAX_SUBKEY_LIST_DEPTH = 8
REG_QWORD = 11
