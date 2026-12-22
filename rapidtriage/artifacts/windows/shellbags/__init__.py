"""Windows ShellBags: folders a user browsed, from BagMRU trees and Registry exports."""

from __future__ import annotations

from .bagmru import collect_native_shellbag_hive
from .provider import WindowsShellbagsProvider, shellbag_core_accuracy_gates
from .shell_items import (
    decode_shell_item_entry,
    decode_shell_item_list,
    join_shell_path,
)
from .trusted_diff import build_shellbag_trusted_diff

__all__ = [
    "WindowsShellbagsProvider",
    "build_shellbag_trusted_diff",
    "collect_native_shellbag_hive",
    "decode_shell_item_entry",
    "decode_shell_item_list",
    "join_shell_path",
    "shellbag_core_accuracy_gates",
]
