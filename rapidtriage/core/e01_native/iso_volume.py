"""Read-only ISO 9660 and Joliet discs (ECMA-119, Joliet Specification 1995), every session of them.

A multisession CD-R gets a new volume descriptor set with each session, and its extents count from the
start of the disc. The last session is the disc as it is shown; the ones before it are its older states.
"""

from __future__ import annotations

import datetime as dt
import struct
from collections.abc import Iterator
from typing import Any

from ..iso9660 import FIRST_DESCRIPTOR_SECTOR, JOLIET_ESCAPES, SECTOR, _name, _text
from .disc_volume import MAX_STATES, DiscNode, DiscVolume, Extent
from .fat_volume import (
    ATTR_DIRECTORY,
    CHAIN_LOOP,
    COPY_BYTES,
    INVALID_ENTRY,
    OUT_OF_VOLUME,
    ClusterMap,
    FatEntryError,
    FatNode,
    FatTime,
)
from .media import NativeImageError

_PRIMARY = b"\x01CD001\x01"
_MAX_DIRECTORY_BYTES = 64 << 20
_HIDDEN, _DIRECTORY, _MORE_EXTENTS = 0x01, 0x02, 0x80


def is_iso(head: bytes) -> bool:
    """Whether the descriptors ``head`` (from byte 32768) begin with an ISO 9660 one."""
    return head[1:6] == b"CD001"


def _time(data: bytes) -> FatTime | None:
    year, month, day, hour, minute, second, quarters = struct.unpack("<BBBBBBb", data)
    try:
        return FatTime(dt.datetime(1900 + year, month, day, hour, minute, second), 15 * quarters)
    except ValueError:
        return None


class IsoVolume(DiscVolume):
    """The ISO 9660 volume at ``base`` of an opened image, as ``_FatWalk`` reads a volume."""

    filesystem = "ISO9660"

    def __init__(self, handle: Any, base: int, size: int) -> None:
        super().__init__(handle, base, size)
        self.serial = 0
        self._set_blocks(SECTOR)
        self._sessions = list(self._find_sessions())
        if not self._sessions:
            raise NativeImageError("ISO 9660 볼륨 정보를 읽지 못해 파일을 추출할 수 없습니다(이미지가 잘렸거나 디스크가 손상됨)")
        self.volume_name, self._root, self._joliet = self._sessions[-1]

    def _find_sessions(self) -> Iterator[tuple[str, DiscNode, bool]]:
        for offset in range(0, self._size, COPY_BYTES):
            data = self._try_read(offset, min(COPY_BYTES, self._size - offset))
            position = data.find(_PRIMARY) if isinstance(data, bytes) else -1
            while position >= 0:
                if position % SECTOR == 0 and position + SECTOR <= len(data):
                    session = self._session((offset + position) // SECTOR, data[position : position + SECTOR])
                    if session is not None:
                        yield session
                position = data.find(_PRIMARY, position + 1)

    def _session(self, number: int, primary: bytes) -> tuple[str, DiscNode, bool] | None:
        """The session whose primary descriptor is block ``number``; None for one of an ISO file stored on the disc."""
        joliet, chosen = False, primary
        for following in range(number + 1, number + FIRST_DESCRIPTOR_SECTOR):
            data = self._try_read(following * SECTOR, SECTOR)
            if not isinstance(data, bytes) or data[1:6] != b"CD001" or data[0] == 255:
                break
            if data[0] == 2 and data[88:91] in JOLIET_ESCAPES:
                joliet, chosen = True, data
        extent, size = struct.unpack_from("<I4xI", chosen, 158)
        start = extent + chosen[157]  # WHY: ISO 9660 puts an extended attribute record before the content
        head = self._try_read(start * SECTOR, 34)
        # WHY: ISO 9660 extents count from the start of the disc, so only a session of this disc finds its root there.
        if not isinstance(head, bytes) or head[0] < 34 or head[32:34] != b"\x01\0" or struct.unpack_from("<I", head, 2)[0] != extent:
            return None
        root = DiscNode("", True, size, start, 0, ATTR_DIRECTORY, extents=((start, size),))
        return _text(chosen[40:72], joliet), root, joliet

    def entries(self, directory: FatNode | None, claims: ClusterMap) -> Iterator[FatNode | FatEntryError]:
        folder = self._root if directory is None else directory
        assert isinstance(folder, DiscNode)
        if folder.size > _MAX_DIRECTORY_BYTES or not 0 < folder.first_cluster < self.last_cluster:
            raise FatEntryError(INVALID_ENTRY if folder.size > _MAX_DIRECTORY_BYTES else OUT_OF_VOLUME)
        if not claims.claim(folder.first_cluster, 1):
            raise FatEntryError(CHAIN_LOOP)
        data = b"".join(self._content(folder))
        position = 0
        parts: tuple[Extent, ...] = ()
        opened = b""
        while position < len(data):
            length = data[position]
            if not length:
                position = (position // SECTOR + 1) * SECTOR  # WHY: ISO 9660 records never span two sectors
                continue
            record = data[position : position + length]
            if length < 34 or len(record) < length or 33 + record[32] > length:
                yield FatEntryError(INVALID_ENTRY)
                position = (position // SECTOR + 1) * SECTOR
                parts = ()
                continue
            name = record[33 : 33 + record[32]]
            extent, size = struct.unpack_from("<I4xI", record, 2)
            flags = record[25]
            if name not in (b"\0", b"\x01"):
                parts = (*(parts if name == opened else ()), (extent + record[1], size))
                opened = name
                if not flags & _MORE_EXTENTS:
                    yield self._node(record, _name(name, self._joliet), parts, folder.first_cluster * SECTOR + position)
                    parts = ()
            position += length

    @staticmethod
    def _node(record: bytes, name: str, extents: tuple[Extent, ...], offset: int) -> DiscNode:
        flags = record[25]
        return DiscNode(
            name=name or "_",
            is_dir=bool(flags & _DIRECTORY),
            size=sum(size for _block, size in extents),
            first_cluster=extents[0][0] or 0,
            entry_offset=offset,
            attributes=(flags & _HIDDEN) << 1 | (ATTR_DIRECTORY if flags & _DIRECTORY else 0),
            modified=_time(record[18:25]),
            extents=extents,
        )

    def _earlier_states(self) -> Iterator[None]:
        newest = self._root, self._joliet
        try:
            for session in self._sessions[-2 : -MAX_STATES : -1]:
                _label, self._root, self._joliet = session
                yield
        finally:
            self._root, self._joliet = newest
