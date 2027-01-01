"""``os.stat_result`` of every evidence file for the length of a run, in a fifth of its memory."""

from __future__ import annotations

import os
import struct

_SHOWN = "IQQIIIQqqq"
"""st_mode, ino, dev, nlink, uid, gid, size and the three times in seconds."""
_SMALL = frozenset({"st_file_attributes", "st_reparse_tag"})


class PackedStat:
    """The fields side by side instead of an object for each of them."""

    __slots__ = ("names", "values")

    def __init__(self, names: tuple[str, ...], values: bytes) -> None:
        self.names, self.values = names, values

    def unpacked(self) -> os.stat_result:
        return unpacked_stat(self.names, self.values)


_LAYOUTS: dict[tuple[str, ...], tuple[struct.Struct, tuple[str, ...]]] = {}
"""The layout for the names that this system adds to the ten fields; the names once, shared by every result."""


def unpacked_stat(names: tuple[str, ...], values: bytes, place: int = 0) -> os.stat_result:
    """The result number ``place`` of the ``values`` of several, one after another."""
    layout, _names = _LAYOUTS[names]
    fields = layout.unpack_from(values, place * layout.size)
    return os.stat_result(fields[: len(_SHOWN)], dict(zip(names, fields[len(_SHOWN) :], strict=True)))


def packed_stat(info: os.stat_result) -> PackedStat | os.stat_result:
    """``info`` packed, or as it is when a field does not fit: a ReFS volume has file numbers of 128 bits."""
    shown, added = info.__reduce__()[1]  # type: ignore[misc]
    names = tuple(added)
    if names not in _LAYOUTS:
        kinds = ("I" if name in _SMALL else "d" if isinstance(value, float) else "q" for name, value in added.items())
        _LAYOUTS[names] = struct.Struct(f"={_SHOWN}{''.join(kinds)}"), names
    layout, names = _LAYOUTS[names]
    try:
        return PackedStat(names, layout.pack(*shown, *added.values()))
    except struct.error:
        return info
