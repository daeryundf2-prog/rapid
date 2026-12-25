"""Windows ShellBags: folders a user browsed, from BagMRU trees and Registry exports."""

from __future__ import annotations

from .bagmru import collect_native_shellbag_hive
from .provider import WindowsShellbagsProvider
from .shell_items import (
    decode_shell_item_entry,
    decode_shell_item_list,
    join_shell_path,
)

__all__ = [
    "WindowsShellbagsProvider",
    "collect_native_shellbag_hive",
    "decode_shell_item_entry",
    "decode_shell_item_list",
    "join_shell_path",
]
