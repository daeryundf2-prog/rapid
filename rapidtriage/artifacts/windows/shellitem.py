"""Bounded ShellItem (SHITEMID) list splitting for Taskband values.

ShellBags item names are decoded by ``shellbags.decode_shell_item_entry``.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator

MAX_SHELLITEM_LIST_BYTES = 1024 * 1024
MAX_SHELLITEMS_PER_LIST = 512


def iter_shellitems(blob: bytes) -> Iterator[bytes]:
    """Split a shellitem list into individual items."""
    if len(blob) > MAX_SHELLITEM_LIST_BYTES:
        return
    cursor = 0
    emitted = 0
    while cursor + 3 <= len(blob) and emitted < MAX_SHELLITEMS_PER_LIST:
        size = struct.unpack_from("<H", blob, cursor)[0]
        if size == 0:
            return
        if size < 3 or cursor + size > len(blob):
            return
        yield blob[cursor : cursor + size]
        emitted += 1
        cursor += size
