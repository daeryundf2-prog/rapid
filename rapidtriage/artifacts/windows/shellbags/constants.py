"""Parser version, capability flags and report blockers of the ShellBags rows."""

from __future__ import annotations

PARSER_VERSION = "windows-shellbags-native-v5"
SHELLBAG_BLOCKERS = [
    "binary shell item payload decoding is not report-grade yet",
    "bag/node relationships require validation against a dedicated ShellBags parser",
    "registry transaction logs are not replayed",
    "deleted or slack ShellBag testimony is not validated",
    "trusted ShellBags parser diff is required",
]
SHELLBAG_CAPABILITIES = {
    "reg_export_shellbag_key_mapping": True,
    "native_user_hive_key_tree_candidates": False,
    "native_string_pivot_candidates": False,
    "native_full_bagmru_walk": True,
    "bag_id_candidate_extraction": True,
    "node_id_candidate_extraction": True,
    "key_last_write_timestamp_hint": True,
    "binary_shell_item_decode": True,
    "bag_node_relationship_validation": False,
    "transaction_log_replay": False,
    "deleted_slack_shellbag_validation": False,
}
