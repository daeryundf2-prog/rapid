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
from .disc_volume import MAX_STATES, OLDER_STATE_SHOWN, DiscNode, DiscVolume, Extent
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
        self._stated_end = 0
        self._newer_session_cut = False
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
        begin, stated = (number - FIRST_DESCRIPTOR_SECTOR) * SECTOR, self._stated_size(primary)
        head = self._try_read(start * SECTOR, 34)
        # WHY: ISO 9660 extents count from the start of the disc, so only a session of this disc finds its root there.
        if not isinstance(head, bytes) or head[0] < 34 or head[32:34] != b"\x01\0" or struct.unpack_from("<I", head, 2)[0] != extent:
            # WHY: File format: the root of a session lies inside it, and an ISO file stored whole on the disc has none past the end of the disc.
            self._newer_session_cut |= self._image_end <= start * SECTOR < begin + stated
            return None
        # WHY: File format: a burner counts the size of a later session from the start of that session or from that of the disc. A size that
        # ends before the root folder is of the first kind; for any other the nearer end is taken, so that no whole disc is called cut.
        self._stated_end = begin + stated if stated <= start * SECTOR else stated
        self._newer_session_cut = False
        root = DiscNode("", True, size, start, 0, ATTR_DIRECTORY, extents=((start, size),))
        return _text(chosen[40:72], joliet), root, joliet

    @staticmethod
    def _stated_size(primary: bytes) -> int:
        """Bytes of the volume by its descriptor, which has the number of blocks in both byte orders; 0 when they differ."""
        blocks, same = struct.unpack_from("<I", primary, 80)[0], struct.unpack_from(">I", primary, 84)[0]
        return blocks * struct.unpack_from("<H", primary, 128)[0] if blocks == same else 0

    def missing_end(self, *, unread: bool) -> tuple[str, str]:
        if self._newer_session_cut:
            return (
                "마지막에 구운 세션의 폴더 목록이 이미지의 끝보다 뒤에 있습니다. 이미지의 끝이 잘려 그 앞 세션의 파일 목록으로 읽었습니다. "
                f"{OLDER_STATE_SHOWN}"
            ), ""
        if self._stated_end <= self._image_end:
            return "", ""
        return (
            f"이미지가 디스크에 적힌 크기보다 {self._stated_end - self._image_end:,}바이트 짧습니다"
            f"(적힌 끝 {self._stated_end:,}바이트, 이미지의 끝 {self._image_end:,}바이트). 이미지의 끝이 잘린 것으로 보입니다. "
            "빠진 자리에 있던 파일은 결과에 없습니다. 그 뒤에 이어 구운 세션이 있었다면 이 이미지로는 알 수 없고, "
            "그때는 지워진 파일이 지금 있는 파일로 나올 수 있습니다. 이미지를 원본 디스크나 취득 기록의 크기, 해시와 비교하세요."
        ), ""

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
