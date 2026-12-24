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
